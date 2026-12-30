#include "stdafx.h"
#include "WeaselTSF.h"
#include "CandidateList.h"
#include "EditSession.h"
#include "LocalSuggestions.h"
#include <NovaLoaderLock.h>
#include <inputscope.h>

namespace {
// A local, opt-in helper publishes an ephemeral PID and nonce only while ready.
// The TSF client never starts a child, connects to a network or waits on a
// pipe.
std::wstring endpoint() {
  wchar_t name[41] = {};
  DWORD bytes = sizeof(name);
  if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Nova", L"LocalSuggestions",
                   RRF_RT_REG_SZ, nullptr, name, &bytes) != ERROR_SUCCESS ||
      bytes != sizeof(name) || name[40] ||
      wcsspn(name, L"0123456789abcdef") != 40)
    return {};
  return name;
}

bool normalField(TfEditCookie ec,
                 ITfContext* context,
                 ITfRange* range,
                 HWND focus) {
  TF_STATUS status{};
  if (context->GetStatus(&status) != S_OK ||
      (status.dwDynamicFlags & (TS_SD_READONLY | TS_SD_LOADING)) ||
      (status.dwStaticFlags & TS_SS_TRANSITORY))
    return false;
  wchar_t cls[128] = {};
  if (!GetClassNameW(focus, cls, 128))
    return false;
  if ((_wcsicmp(cls, L"Edit") == 0 || !_wcsnicmp(cls, L"RichEdit", 8)) &&
      ((GetWindowLongPtrW(focus, GWL_STYLE) & ES_PASSWORD) ||
       SendMessageW(focus, EM_GETPASSWORDCHAR, 0, 0)))
    return false;

  // Accept ordinary text scopes only. Password, PIN, private, personal data
  // and unrecognised explicit scopes must not reach the helper.
  static constexpr GUID scopeKey = {
      0x1713dd5a,
      0x68e7,
      0x4a5b,
      {0x9a, 0xf6, 0x59, 0x2a, 0x59, 0x5c, 0x77, 0x8d}};
  com_ptr<ITfReadOnlyProperty> property;
  if (context->GetAppProperty(scopeKey, &property) != S_OK || !property)
    return false;
  CComVariant value;
  if (FAILED(property->GetValue(ec, range, &value)))
    return false;
  if (value.vt == VT_EMPTY)
    return true;  // Desktop editors without an explicit input scope.
  if (value.vt != VT_UNKNOWN || !value.punkVal)
    return false;
  com_ptr<ITfInputScope> input;
  if (FAILED(value.punkVal->QueryInterface(&input)) || !input)
    return false;
  InputScope* scopes = nullptr;
  UINT count = 0;
  bool ok = input->GetInputScopes(&scopes, &count) == S_OK && scopes && count;
  for (UINT i = 0; ok && i < count; ++i) {
    switch (scopes[i]) {
      case IS_DEFAULT:
      case IS_SEARCH:
      case IS_SEARCH_INCREMENTAL:
      case IS_CHINESE_HALFWIDTH:
      case IS_CHINESE_FULLWIDTH:
      case IS_NATIVE_SCRIPT:
      case IS_CHAT:
        break;
      default:
        ok = false;
    }
  }
  CoTaskMemFree(scopes);
  return ok;
}

bool caretAt(TfEditCookie ec, ITfContext* ctx, com_ptr<ITfRange>& range) {
  TF_SELECTION sel{};
  ULONG count = 0;
  if (ctx->GetSelection(ec, TF_DEFAULT_SELECTION, 1, &sel, &count) != S_OK ||
      count != 1 || !sel.range)
    return false;
  range.Attach(sel.range);
  BOOL empty = FALSE;
  return !sel.style.fInterimChar && range->IsEmpty(ec, &empty) == S_OK && empty;
}

bool readLeft(TfEditCookie ec, ITfRange* caret, std::wstring& text) {
  com_ptr<ITfRange> left;
  LONG shift = 0;
  wchar_t buf[512] = {};
  ULONG size = 0;
  if (caret->Clone(&left) != S_OK || !left ||
      FAILED(left->ShiftStart(ec, -512, &shift, nullptr)) || shift >= 0 ||
      FAILED(left->GetText(ec, 0, buf, 512, &size)) || !size ||
      size != static_cast<ULONG>(-shift))
    return false;
  size_t begin = 0;
  for (ULONG i = 0; i < size; ++i)
    if (buf[i] == 0 || buf[i] == 0xfffc)
      begin = i + 1;
  if (begin < size && buf[begin] >= 0xdc00 && buf[begin] <= 0xdfff)
    ++begin;
  text.assign(buf + begin, size - begin);
  return !text.empty();
}

// The cookie and references captured by the function never outlive a
// TF_ES_SYNC call. No lock is held during inference.
class CheckCaret final : public CEditSession {
 public:
  CheckCaret(WeaselTSF* tip,
             ITfContext* ctx,
             std::function<bool(TfEditCookie)> f)
      : CEditSession(tip, ctx), check(std::move(f)) {}
  STDMETHODIMP DoEditSession(TfEditCookie ec) override {
    try {
      return check(ec) ? S_OK : E_FAIL;
    } catch (...) {
      return E_FAIL;
    }
  }
  std::function<bool(TfEditCookie)> check;
};
}  // namespace

struct WeaselTSF::Suggestion {
  HWND focus = nullptr;
  com_ptr<ITfContext> context;
  com_ptr<ITfRange> anchor;
  std::wstring name, prefix;
  HANDLE pipe = INVALID_HANDLE_VALUE;
  ULONGLONG deadline = 0;
  bool showing = false;
  bool polling = false;
  int selected = -1;
  local_suggestions::Reply reply;

  ~Suggestion() {
    if (pipe != INVALID_HANDLE_VALUE)
      CloseHandle(pipe);
  }

  bool request() {
    const auto path = L"\\\\.\\pipe\\NovaSuggestions-" + name;
    pipe = CreateFileW(
        path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    if (pipe == INVALID_HANDLE_VALUE)
      return false;
    ULONG pid = 0;
    DWORD local = 0, remote = 0, sent = 0;
    DWORD mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    const DWORD bytes = static_cast<DWORD>(prefix.size() * sizeof(wchar_t));
    return GetNamedPipeServerProcessId(pipe, &pid) &&
           pid == wcstoul(name.substr(0, 8).c_str(), nullptr, 16) &&
           ProcessIdToSessionId(GetCurrentProcessId(), &local) &&
           GetNamedPipeServerSessionId(pipe, &remote) && remote == local &&
           SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr) &&
           WriteFile(pipe, prefix.data(), bytes, &sent, nullptr) &&
           sent == bytes;
  }

  // 0 pending, -1 closed/invalid, 1 one complete message.
  int receive() {
    wchar_t buf[512];
    DWORD size = 0;
    if (!ReadFile(pipe, buf, sizeof(buf), &size, nullptr))
      return GetLastError() == ERROR_NO_DATA ? 0 : -1;
    CloseHandle(pipe);
    pipe = INVALID_HANDLE_VALUE;
    if (!size || size % sizeof(wchar_t))
      return -1;
    reply = local_suggestions::Reply::parse({buf, size / sizeof(wchar_t)});
    return reply.choices.empty() && reply.notice.empty() ? -1 : 1;
  }
};

bool WeaselTSF::_SuggestionFocus(ITfContext* context, HWND focus) {
  com_ptr<ITfDocumentMgr> doc;
  com_ptr<ITfContext> top;
  return _syncWnd && _pThreadMgr && _cand && focus && focus == ::GetFocus() &&
         GetAncestor(focus, GA_ROOT) == GetForegroundWindow() && context &&
         context == _pTextEditSinkContext.p &&
         !(_activateFlags & (TF_TMF_SECUREMODE | TF_TMF_UIELEMENTENABLEDONLY |
                             TF_TMF_CONSOLE)) &&
         !_status.disabled && !_status.ascii_mode && !_status.composing &&
         !_IsComposing() && !_cand->IsUILess() &&
         _pThreadMgr->GetFocus(&doc) == S_OK && doc &&
         doc->GetTop(&top) == S_OK && top.p == context &&
         !_IsKeyboardDisabled();
}

void WeaselTSF::_CancelSuggestion() noexcept {
  if (!_suggestion)
    return;
  _suggestion.reset();
  if (!nova_win::IsLoaderLockHeld()) {
    if (_syncWnd)
      KillTimer(_syncWnd, kSuggestionTimer);
    if (_suggestionPanel) {
      _suggestionPanel->Hide();
      _suggestionPanel->ResetInputPosition();
      _suggestionPanel->ctx().clear();
    }
  }
}

void WeaselTSF::_AfterCommit(TfEditCookie ec,
                             ITfContext* context,
                             const std::wstring& commit) noexcept {
  try {
    _CancelSuggestion();
    std::wstring name = endpoint();
    HWND focus = ::GetFocus();
    if (name.empty() || !_SuggestionFocus(context, focus))
      return;
    auto s = std::make_shared<Suggestion>();
    s->focus = focus;
    s->name = std::move(name);
    s->context = context;
    if (!caretAt(ec, context, s->anchor) ||
        !normalField(ec, context, s->anchor, focus) ||
        !readLeft(ec, s->anchor, s->prefix) ||
        !local_suggestions::accepts(s->prefix, commit) ||
        !_SuggestionFocus(context, focus) || !s->request())
      return;
    s->deadline = GetTickCount64() + 3500;
    if (SetTimer(_syncWnd, kSuggestionTimer, 40, nullptr))
      _suggestion = std::move(s);
  } catch (...) {
    _CancelSuggestion();
  }
}

void WeaselTSF::_PollSuggestion() noexcept {
  auto s = _suggestion;
  if (!s || s->polling)
    return;
  s->polling = true;
  struct Guard {
    bool& busy;
    ~Guard() { busy = false; }
  } guard{s->polling};
  auto discard = [&] {
    if (_suggestion == s)
      _CancelSuggestion();
  };
  try {
    if (GetTickCount64() >= s->deadline || endpoint() != s->name ||
        !_SuggestionFocus(s->context, s->focus)) {
      discard();
      return;
    }
    if (!s->showing) {
      int ready = s->receive();
      if (ready < 0)
        discard();
      if (ready <= 0)
        return;
    } else if (s->selected < 0) {
      return;  // OnEndEdit invalidates visible rows on text/selection changes.
    }
    const bool click = s->selected >= 0;
    RECT rect{};
    auto verify = [&](TfEditCookie ec) {
      com_ptr<ITfRange> caret;
      com_ptr<ITfContextView> view;
      LONG delta = 0;
      BOOL clipped = FALSE;
      std::wstring current;
      if (_suggestion != s || !caretAt(ec, s->context, caret) ||
          !normalField(ec, s->context, caret, s->focus) ||
          s->anchor->CompareStart(ec, caret, TF_ANCHOR_START, &delta) != S_OK ||
          delta || !readLeft(ec, caret, current) || current != s->prefix ||
          s->context->GetActiveView(&view) != S_OK || !view ||
          view->GetTextExt(ec, caret, &rect, &clipped) != S_OK || clipped ||
          rect.bottom <= rect.top || !_SuggestionFocus(s->context, s->focus) ||
          _suggestion != s)
        return false;
      if (!click)
        return true;
      const auto& word = s->reply.choices.at(s->selected);
      _CancelSuggestion();
      com_ptr<ITfInsertAtSelection> insert;
      if (FAILED(s->context->QueryInterface(&insert)) || !insert ||
          insert->InsertTextAtSelection(ec, TF_IAS_NOQUERY, word.data(),
                                        static_cast<LONG>(word.size()),
                                        nullptr) != S_OK)
        return false;
      _needSurroundingSync = true;
      _hadExternalEdit = true;
      _justFinishedSelfEdit = true;
      _AfterCommit(ec, s->context, word);
      return true;
    };
    com_ptr<CheckCaret> session;
    session.Attach(new CheckCaret(this, s->context, verify));
    HRESULT result = E_FAIL;
    const DWORD flags = TF_ES_SYNC | (click ? TF_ES_READWRITE : TF_ES_READ);
    if (s->context->RequestEditSession(_tfClientId, session, flags, &result) !=
            S_OK ||
        result != S_OK || _suggestion != s || click) {
      discard();
      return;
    }

    // Separate UI object, same Nova renderer, theme and caret placement.
    // No preedit, input engine, digit bindings or dictionary callbacks.
    if (!_suggestionPanel)
      _suggestionPanel = std::make_shared<weasel::UI>();
    auto ui = _suggestionPanel;
    HWND owner = GetAncestor(s->focus, GA_ROOT);
    if (ui->hwnd() && GetWindow(ui->hwnd(), GW_OWNER) != owner)
      ui->Destroy(false);
    ui->style() = _cand->style();
    ui->style().candidate_abbreviate_length = 0;
    if (!ui->hwnd() && !ui->Create(owner)) {
      discard();
      return;
    }
    auto choose = [weak = std::weak_ptr<Suggestion>(s)](size_t index) {
      if (auto row = weak.lock(); row && row->showing && row->selected < 0 &&
                                  index < row->reply.choices.size())
        row->selected = static_cast<int>(index);
    };
    ui->SetUICallBack([choose](size_t* i, size_t*, bool*, bool*) {
      if (i)
        choose(*i);
    });
    ui->novaCallback() = [choose](int kind, int value) {
      if (kind == weasel::NOVA_ACT_SELECT && value >= 0)
        choose(static_cast<size_t>(value));
    };
    weasel::Context ctx;
    ctx.nova.on = true;
    ctx.cinfo.is_last_page = true;
    ctx.cinfo.totalPages = 1;
    ctx.aux.str = s->reply.notice;
    for (const auto& word : s->reply.choices) {
      ctx.cinfo.candies.emplace_back(word);
      ctx.cinfo.comments.emplace_back();
      ctx.cinfo.labels.emplace_back();
    }
    auto status = _status;
    status.composing = true;  // Render only. Never set the TSF composition.
    ui->UpdateInputPosition(rect);
    ui->Update(ctx, status);
    if (_suggestion == s) {
      s->showing = true;
      s->deadline = GetTickCount64() + 8000;
      ui->Show();
    }
  } catch (...) {
    discard();
  }
}

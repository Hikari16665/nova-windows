#pragma once
#include <algorithm>
#include <string>
#include <vector>

// A reply contains either one non-actionable notice or up to five alternatives.
// No commands, key bindings, markup or serialized objects cross this boundary.
namespace local_suggestions {
struct Reply {
  std::wstring notice;
  std::vector<std::wstring> choices;

  static Reply parse(const std::wstring& message) {
    Reply result;
    if (message.size() < 2 || message.size() > 512)
      return {};
    for (size_t pos = 0; pos < message.size();) {
      size_t end = message.find(L'\n', pos);
      if (end == std::wstring::npos)
        end = message.size();
      if (end <= pos + 1 || end - pos > 65 || end + 1 == message.size())
        return {};
      std::wstring value = message.substr(pos + 1, end - pos - 1);
      if (value.find_first_not_of(L" ") == std::wstring::npos)
        return {};
      for (wchar_t c : value)
        if (c < 32 || (c >= 127 && c <= 159) || c == L'_' ||
            (c >= 0x200b && c <= 0x200f) || (c >= 0x2028 && c <= 0x202e) ||
            (c >= 0x2060 && c <= 0x206f) || c == 0xfffc || c == 0xfeff)
          return {};
      if (message[pos] == L'!' && pos == 0 && end == message.size()) {
        result.notice = value;
        break;
      }
      if (message[pos] != L'+' || result.choices.size() == 5 ||
          std::find(result.choices.begin(), result.choices.end(), value) !=
              result.choices.end())
        return {};
      result.choices.push_back(value);
      pos = end + 1;
    }
    return result;
  }
};

inline bool accepts(const std::wstring& prefix, const std::wstring& commit) {
  return !commit.empty() && prefix.size() >= commit.size() &&
         prefix.compare(prefix.size() - commit.size(), commit.size(), commit) ==
             0;
}
inline bool chinese(const std::wstring& commit) {
  return std::any_of(commit.begin(), commit.end(), [](wchar_t c) {
    return (c >= 0x3400 && c <= 0x9fff) || (c >= 0xf900 && c <= 0xfaff);
  });
}
}  // namespace local_suggestions

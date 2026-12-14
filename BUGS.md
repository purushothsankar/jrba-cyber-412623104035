# BUGS.md – six corrected helper bugs

| # | Function | What goes wrong | Cause in the code | Fix | How I found it |
|---|---|---|---|---|---|
| 1 | `parse_syslog_ts` | A one-digit day such as `Nov 8` raises a split/unpack error | Splitting on one literal space creates an empty day field | Parse whitespace with `split()` | Test `Nov 8 02:10:03` against the expected datetime |
| 2 | `is_private_ip` | Addresses such as `100.64.0.1` can be incorrectly classified as private | `startswith("10")` also matches unrelated first octets | Parse octets and check exact RFC1918 ranges | Compare `100.64.0.1` and `172.31.5.1` |
| 3 | `defang` | Only the first dot is replaced | `replace` was limited to one occurrence | Replace every dot after changing `http` to `hxxp` | Assert the full multi-dot URL result |
| 4 | `shannon_entropy` | Entropy values are too small | Uses `log10` instead of `log2` | Use `math.log2` | Check `ab` = 1.0 and `abcd` = 2.0 |
| 5 | `roundup` | CVSS scores are rounded to nearest rather than always upward | Uses Python `round()` | Use ceiling at one decimal with a tiny tolerance for floating-point artefacts | Check 4.02 = 4.1, 4.0 = 4.0 and 7.51 = 7.6 |
| 6 | `cvss_severity` | Score 9.0 is labelled High | High upper boundary includes 9.0 | Make High strictly less than 9.0; 9.0 and above are Critical | Check 8.9 and 9.0 |

The fixes preserve the supplied helper function names and keep `url_domain`, `levenshtein` and `sha256_hex` unchanged.

# THIRD-PARTY-LICENSES

CyberSecCat Fence is released under Apache 2.0 (see [LICENSE](LICENSE)). Following the actual import graph of the published code, this file lists, package by package, the third-party dependencies needed for generation and verification runs, together with their licenses and evidence links, so that users can verify them independently.

Verified as of 2026-09-28 (per-package PyPI project pages / license texts checked).

## Dependency License List

| Package | Introduced via | License | Compatible with Apache 2.0 | Evidence |
|---|---|---|---|---|
| [pydantic](https://pypi.org/project/pydantic/) | Direct dependency (`blackboard/schema.py`, `scope_engine/token_schema.py`) | MIT | ✓ permissive, non-copyleft | [LICENSE text](https://raw.githubusercontent.com/pydantic/pydantic/main/LICENSE) |
| [cryptography](https://pypi.org/project/cryptography/) | Direct dependency (`fence/receipts.py`) | Apache-2.0 OR BSD-3-Clause (dual license, either option at choice; this project uses the **Apache-2.0** option, same as the project's primary license) | ✓ | [PyPI project page](https://pypi.org/project/cryptography/) (SPDX License expression) |
| [cffi](https://pypi.org/project/cffi/) | Transitive dependency of cryptography | MIT-0 | ✓ | [PyPI project page](https://pypi.org/project/cffi/) (SPDX License expression) |
| [pycparser](https://pypi.org/project/pycparser/) | Transitive dependency of cffi | BSD-3-Clause | ✓ | [PyPI project page](https://pypi.org/project/pycparser/) (SPDX License expression) |
| [pydantic-core](https://pypi.org/project/pydantic-core/) | Transitive dependency of pydantic | MIT | ✓ | [PyPI project page](https://pypi.org/project/pydantic-core/) |
| [typing-extensions](https://pypi.org/project/typing-extensions/) | Transitive dependency of pydantic | PSF License | ✓ permissive | [PyPI project page](https://pypi.org/project/typing-extensions/) |

## Notes

- **Zero-third-party-dependency files**: `fence/jcs.py`, `fence/ots_anchor.py`, `fence/__init__.py`, and `deploy/fence_selfcheck.py` use only the Python standard library (the latter calls the Docker CLI via subprocess); they incur no third-party license obligations.
- **Not included**: opentimestamps (LGPLv3+) is currently not in the dependency graph — when the library is absent, the verifier's "anchor cryptographic re-verification" check is explicitly counted as deferred (an honest downgrade, never masquerading as verified). If you install it yourself to enable that feature, LGPLv3+ obligations apply; see the install notes in the [README](README.md).
- **Distribution boundary**: this repository does not vendor, distribute, or modify the source of any third-party package listed above; all dependencies are installed by users via pip, and each package's license follows its upstream publication.

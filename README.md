# server-json-check

Catch MCP Registry `server.json` mistakes offline, before you publish, with the registry source behind each finding.

[![Checks](https://github.com/bde-labs/server-json-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/server-json-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/server-json-check server-json-check path/to/server.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/server-json-check
server-json-check path/to/server.json

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/server-json-check.git && cd server-json-check
python3 -B -m server_json_check samples/clean_server.json
python3 -B -m server_json_check samples/bad_server.json
bash check
```

Output of `python3 -B -m server_json_check samples/bad_server.json` (exit code 1):

```text
samples/bad_server.json:/name name-and-namespace error: internal/validators/validators.go parseServerName: name passes the 2025-12-11 JSON Schema but fails serverNameRegex
samples/bad_server.json:/version version error: internal/validators/validators.go validateVersion looksLikeVersionRange: reserved or range version
samples/bad_server.json:/_meta/other~1key meta-size warning: internal/validators/validators.go validatePublisherExtensions: key will be silently dropped on publish
samples/bad_server.json:/description meta-size error: internal/validators/schemas/2025-12-11.json ServerDetail.properties.description: invalid description
samples/bad_server.json:/packages/0/registryBaseUrl packages-and-ownership error: internal/validators/package.go ValidatePackage: registry mirror is not allowed
samples/bad_server.json:/packages/0/transport/url transports-and-remotes error: internal/validators/validators.go validatePackageTransport: stdio cannot have a URL
samples/bad_server.json:/remotes/0/url transports-and-remotes error: internal/validators/remote_url.go; internal/validators/validators.go validateRemoteTransport: remote host is not allowed
```

An offline Python 3.9+ linter for synthetic MCP Registry submissions. It uses only the Python standard library. The rules refer to `modelcontextprotocol/registry` commit `0a04a16817d437563b0106b6ec978149ec70ee0e` (v1.8.21), including schema `2025-12-11`.

Run from this directory:

```sh
python3 -B -m server_json_check --login github:example-user --npm samples/clean_package.json --pypi-readme samples/clean_pypi_readme.txt --oci-labels samples/clean_oci_labels.json samples/clean_server.json
python3 -B -m server_json_check --json samples/clean_server.json
bash check
```

The login may be `github:<user>`, `github-org-owner:<org>`, or `domain:<domain>`. The optional files provide local ownership evidence. The tool does not contact a registry. Findings use JSON pointers and identify their source. Exit status is 0 without errors, 1 for lint errors, and 2 for command line or input errors. Warnings and informational findings do not change the exit status.

| Rule | Registry source |
| --- | --- |
| Names and permissions | `internal/validators/validators.go` `parseServerName`; `internal/api/handlers/v0/auth/common.go` `BuildPermissions`; schema `2025-12-11` |
| Versions | `internal/validators/validators.go` lines 35–59 and 371–429; `internal/service/versioning.go` `IsSemanticVersion` |
| Packages and ownership | `internal/validators/package.go` `ValidatePackage` and `ownershipCheckIndices`; `internal/validators/registries/` |
| Transports and remote addresses | `internal/validators/validators.go` `validatePackageTransport`; `internal/validators/remote_url.go` lines 116–156, 277–440, 444–652 and 662–689 |
| Metadata, schema, and sizes | `internal/validators/validators.go` `validatePublisherExtensions`, `validateTitle`, `validateIcons`, `validateRepository`; `internal/validators/submission_size.go`; schema `2025-12-11` |

Size checks count the bytes that Go's `json.Marshal` writes (`server_json_check/gojson.py`), not Python's `json.dumps` output:

- Strings keep the short escapes `\b`, `\f`, `\n`, `\r`, `\t`, `\"` and `\\` (two bytes). Other control characters, `<`, `>`, `&`, U+2028 and U+2029 take six bytes (`\u00XX`). A lone surrogate counts as U+FFFD (three bytes).
- Numbers count as Go writes a decoded `float64`: plain decimal digits unless the magnitude is below `1e-6` or at least `1e21`. So `1e20` counts as `100000000000000000000` (21 bytes) and `1.0` counts as `1`.

This tool does not publish, authenticate, resolve DNS, query package registries, verify remote ownership, or replace a live registry validation. Sidecar files are synthetic local evidence, not proof of control.

## Contributing

Bug reports, new synthetic submissions and rule updates that cite a `modelcontextprotocol/registry` commit are welcome.
Open an issue at https://github.com/bde-labs/server-json-check/issues or start a thread at https://github.com/bde-labs/server-json-check/discussions.
Run `bash check` before you send a pull request; it must exit 0.

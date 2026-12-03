# libmc roadmap

libmc is the foundation library for C projects under the `modern-c` contract. A project pins it in `deps.lock`, runs the build and gets arenas, strings, one error model, containers, text, the common data formats and networking, with nothing to install but a C compiler, `curl` and `tar`. It grows toward a C counterpart to Apple's Foundation: what a program needs to call web APIs, serve a web app, send mail, move files and read the formats people exchange, in one library with one style.

It is not a port of Foundation's API, not a shared library with a stable ABI, and not for Windows until `src/platform/` has a Windows implementation. This file covers one repository, [sangar/libmc](https://github.com/sangar/libmc).

Checked on 2026-12-03

## Focus

Our own projects under the `modern-c` contract, such as dbox, bprocs and httpbed, use libmc and get their shared code from it, so in this file's terms it is in beta. The data formats; the HTTP, S3, mail, FTP and DNS clients; an HTTP server with TLS, HTTP/2, compression and Let's Encrypt; and, since 1 December 2026, an inbound SMTP server are all in. The next stage is a libmc server on the open internet, carrying real traffic:

1. **Master green again:** the macOS job has failed on every merge since 1 December 2026. See [Where we are](#where-we-are).
2. **The HTTP server on the open internet:** large files and ranges, then a web app served from its own binary. See [HTTP server](#http-server).
3. **SSH and SFTP:** this still waits for libssh2 to build with mbedTLS 4. See [SSH and SFTP](#ssh-and-sftp).

Small items, such as the flaky watch test, wait unless they block one of these.

## Principles

- **Nothing to install.** `deps.lock` pins every dependency by the hash of its content and the build fetches it from this repository's `deps-<name>-<version>` releases. A fresh clone needs a C compiler, `curl` and `tar`; see `modern-c` rule 10.
- **One branch per capability.** HTTP, Markdown, XML, SMTP, FTP and SSH each land through their own branch and pull request. Everything HTTP, HTTP/2 and response compression included, belongs to `http-client`.
- **curl before another library.** A protocol curl speaks is turned on in [`tools/curl-config.sh`](tools/curl-config.sh), not added as a new dependency. curl already carries the code for WebSocket, compiled out today, and for URL parsing.
- **Safe defaults for input from the network.** HTTPS only unless a test asks for plain HTTP, allowed hosts checked on every redirect, and limits on time and size. Markdown from users renders without raw HTML.
- **Servers are proven in httpbed first.** Server pieces are built and attacked in httpbed, against libmicrohttpd, llhttp, h2spec and Pebble, and move here one module at a time once their tests hold.
- **A new dependency needs an approved decision report.** Each one is chosen with a `c-libraries` report, as `modern-c` rule 11 requires.

## Where we are

`master` is at `d9548fa` from 2 December 2026. Since the last check, PRs #48 to #81 have merged. They finish hardening the HTTP server (PRs #48, #51 and #57 to #59) and add the pieces of an S3-compatible server: SigV4 checks, aws-chunked bodies, byte ranges, checksums and file sync (PRs #49, #52 to #55). Mail grew from sending to receiving: parsing messages, an inbound SMTP server with SPF, DKIM and DMARC, and DNS on c-ares underneath (PRs #66, #69, #70, #72 and #78). The terminal area gained themes, OKLab colours, links and the kitty keyboard protocol (PRs #75, #76 and #81), and the platform area process streaming, process and socket details, and timeouts (PRs #61, #74, #77 and #80). Also in: an XML writer (PR #50), a pool of items freed one at a time and in-place arena growth (PRs #62 and #63), `Accept-Language` (PR #64), PBKDF2 (PR #65), TLS 1.3 session tickets (PR #68) and IP addresses (PR #71).

| Branch | State | Last commit | Tests |
|---|---|---|---|
| `master` | Merged | `d9548fa`, 2 Dec 2026, PR #81 | GitHub CI fails on macOS since 1 December 2026; Linux x86_64 and aarch64 with clang 18 and gcc 14, and the cross builds, pass |

On macOS, `process_info_describes_a_group_that_can_be_killed` fails with "the group is gone" on every merge from PR #78 on, though it passed when PR #77 added it on 30 November. The same macOS runs log misaligned loads inside c-ares's `ares_sysconfig_mac.c` under UBSan, which do not fail the job.

On 24 October 2026 dependencies stopped being committed. curl and mbedTLS would have added 13.7 MB of source, 5.5 MB in git, to every clone and to every project that pins libmc. `deps.lock` now pins each dependency by content hash, the build fetches it, and cyaml, yyjson, utf8proc, mbedTLS, curl, nghttp2 and zlib are published as `deps-*` releases.

The first GitHub CI run of the HTTP client failed on Linux, where it had passed locally. The test's HTTP/2 server closed the connection with the client's last frames unread, and Linux then resets the connection, discarding the response. Keeping the connection open until the client closes it showed a second fault: destroying the last `HttpClient` frees mbedTLS's crypto state, which the test server shares, so the TLS test server held an `HttpClient` of its own until PR #34 kept that state alive after the last client goes.

Under gcc's sanitizers on Linux, the billion laughs test of XML took 100 seconds and timed the suite out, against 2 seconds under clang's; its innermost entity is now 1 KiB, so Expat's check comes after far fewer expansions. The same slowness hit TLS: an HTTPS test moving 2 MiB took 13 seconds under gcc 14, so it now moves 64 KiB each way. `watch_outlives_many_removed_directories` fails about 2 runs in 7 on macOS, failed again during PR #45, and is not fixed yet.

A server that closed right after an error response could lose that response to a reset; PR #48 fixed it on 27 October 2026.

## HTTP client

Done. Merged on 24 October 2026 through PR #19: `mc/net/http.h` on curl and mbedTLS, with HTTP/2 through nghttp2 and gzip and deflate through zlib, on macOS and both Linux targets. The bar was Go's `net/http`, which uses HTTP/2 and decodes compressed responses without being asked; a libmc caller gets the same.

- [x] **Trusted roots in minimal containers.** `ubuntu:24.04` has no bundle of trusted roots, so every request failed until `ca-certificates` was installed. Mozilla's roots, from curl's extract of 20 October 2026, are pinned as `deps-cacert-2026-10-20` and built into libmc, and the client uses them where `ca_file` is empty and the system has no bundle, as Go's `x509roots/fallback` does. `tools/cacert.sh` writes a newer extract into `deps/cacert`.

## Markdown and XML

Done. Merged on 24 October 2026 through PRs #21 and #22: the two formats projects use most that libmc lacked.

- [x] **Render Markdown to HTML.** Merged on 24 October 2026 through PR #21: `mc/encoding/markdown.h` renders CommonMark 0.31.2 with GitHub's tables, task lists, strikethrough and autolinks, which is what people expect from Markdown since GitHub. Raw HTML in Markdown from users lets them inject scripts, so by default it is shown as text and links to `javascript:`, `vbscript:`, `file:` and `data:` URLs are emptied, as cmark does; `allow_html` turns both off for trusted text.
      1. [x] **A decision report, md4c against cmark-gfm, approved** on 24 October 2026. cmark-gfm's last release is from July 2023 and keeps its extensions in a process-wide registry; md4c 0.6.0 is from September 2026 and has no global state.
      2. [x] **md4c pinned and wrapped.** md4c's own HTML renderer has no link filter, so libmc renders from md4c's callbacks itself. The output matches all 652 examples of the CommonMark spec, which come with md4c in `deps/md4c/test/spec.txt`; in three of them GitHub's autolinks link a bare URL, as GitHub does.
- [x] **Read XML.** Merged on 24 October 2026 through PR #22: `mc/encoding/xml.h` reads a document into start tags, end tags and text, like the tokens of Go's `xml.Decoder`, with names as written and namespaces not resolved. A tree, as Go's `Unmarshal` gives, waits for a project that needs one.
      1. [x] **A decision report, Expat against libxml2, approved** on 24 October 2026. libxml2's maintainer stepped down in September 2025; Expat 2.9.0 is from October 2026 and fixes vulnerabilities as they come.
      2. [x] **Expat pinned,** with `src/encoding/expat_config.h` written by hand. It seeds its hash salt with `getentropy`, which macOS and glibc both have, so one configuration fits both.
      3. [x] **The event API,** with Expat's protection against entity expansion ("billion laughs") left on and external entities never loaded, both tested. Against James Clark's XML test cases, which may not be redistributed in part and so are not in the tests, it refuses all 186 malformed documents and matches the canonical form of the 113 valid ones that have no processing instructions, except 4 whose canonical form keeps notation declarations.

## Mail and file transfer

Done. Sending and file transfer merged on 24 October 2026 through PRs #24 and #26, receiving on 1 December 2026 through PR #78. Both use the curl libmc already pins, each with its protocol turned on in `tools/curl-config.sh`.

- [x] **Send mail with attachments.** Merged on 24 October 2026 through PR #24. Go's `net/smtp` is frozen and takes the message as raw bytes, leaving MIME to the caller; Python's `email` package and Node's nodemailer build it from fields, and so does `smtp_send`: from, to, cc and bcc, a UTF-8 subject and names as RFC 2047 words, the text with an HTML alternative, and attachments with UTF-8 file names as RFC 2231 has them. It sends over SMTPS or STARTTLS only, and refuses a server that offers no STARTTLS before the password or the mail leaves. SMTP and MIME are on in `tools/curl-config.sh`. Tested against a server in the tests, not yet against a real provider.
- [x] **Upload and download files over FTP.** Merged on 24 October 2026 through PR #26. Python's `ftplib` and Go's `jlaffaye/ftp` keep a connection open across calls, and so does an `FtpClient` in `mc/net/ftp.h`: it uploads, downloads and lists, streaming between the server and local files, and takes a `Cancel` as the S3 client does. It requires TLS, through AUTH TLS for `ftp://` or from the start for `ftps://`, for the data connections too; plain FTP only when the caller sets `allow_plain_ftp`. FTP is on in `tools/curl-config.sh`. Tested against a server in the tests, and once against vsftpd 3.0.5 in `ubuntu:24.04` in both modes, with its default of requiring TLS session reuse on data connections.
- [x] **Receive mail.** Merged on 1 December 2026 through PR #78, on PR #66's message parser and PR #70's DNS: `mc/net/smtp_server.h` accepts mail and checks it with SPF, DKIM and DMARC (`spf.h`, `dkim.h`, `dmarc.h`).

## SSH and SFTP

Blocked. curl speaks SSH and SFTP through libssh2 (BSD), which needs a crypto library underneath. [libssh2 1.11.1 does not build with mbedTLS 4.x](https://github.com/libssh2/libssh2/pull/2284), and the pull request that moves its mbedTLS backend to the PSA API is open and, by its author on 5 October 2026, needs a heavy rework or a fresh start. On 3 December 2026, 1.11.1 from October 2024 was still the latest release, and the pull request was still open, last updated on 6 November.

- [ ] **Run commands and move files over SSH.** `mc/net/ssh.h` on a branch `ssh`, once a libssh2 release builds with mbedTLS 4. Check each libssh2 release until then.

## HTTP server

Now. Web apps in C, such as those the `c-web-apps` skill builds, should each be served from their own binary, with what [Thruster](https://github.com/basecamp/thruster) puts in front of Rails: HTTP/2, Let's Encrypt, compression and caching. All of that merged on 27 October 2026, and the hardening on 28 October. What is left is large files, then putting it on the internet. This section is done when a web app serves real users from its own binary, with certificates from Let's Encrypt.

- [x] **Wait on many sockets.** Merged on 27 October 2026 through PR #32: `mc/platform/poll.h` on kqueue and epoll, and the `net_try_*` calls. A decision report, approved on 26 October 2026, chose our own poller over libuv, because readiness fits mbedTLS and nghttp2 better than libuv's completions do.
- [x] **Serve HTTP/1.1.** Merged on 27 October 2026 through PR #33: `mc/net/http_server.h` on llhttp, which is pinned with httpbed's patch that refuses extra spaces in the request line. It refuses any request that is ambiguous. In httpbed it agrees with libmicrohttpd and llhttp on 55 conformance cases and on 432,000 fuzzed inputs.
- [x] **TLS and HTTP/2.** Merged on 27 October 2026 through PRs #43 and #44: `mc/net/tls.h` on mbedTLS, and HTTP/2 on nghttp2 when ALPN chooses it. h2spec passes 138 of its 146 cases. In the other 8, nghttp2 1.70 follows RFC 9113 where h2spec follows RFC 7540, and none of them lets a request through.
- [x] **Compression and static files.** Merged on 27 October 2026 through PR #45: gzip with random padding against BREACH, as Thruster does, and `mc/net/static_files.h` with ETags, 304 and a memory cache of Thruster's size, 64 MiB in total and 1 MiB per file.
- [x] **Certificates from Let's Encrypt.** Merged on 27 October 2026 through PR #46: `mc/net/acme.h`, with HTTP-01 and TLS-ALPN-01 challenges, renews certificates in the background and swaps them in without a restart. The whole flow passes in httpbed against Pebble, Let's Encrypt's test CA.
- [x] **Stream bodies.** Merged on 27 October 2026 through PR #47, for uploads of several gigabytes. A stream handler reads an upload as it arrives and writes a response in pieces, with flow control over HTTP/1.1 and HTTP/2.
- [x] **Send the status before closing.** Merged on 27 October 2026 through PR #48: after a response that closes the connection, such as 413, the server shuts its sending side and discards input until EOF, so a reset no longer overtakes the response.
- [x] **Harden it.** Merged on 27 and 28 October 2026 through PRs #51 and #57 to #59: fuzz and ThreadSanitizer builds, a fix for a use-after-free when HTTP/2 resets a waiting request, static files kept under their root through symlinks, explicit HTTP/2 reset, settings and header-list limits, and a cap on the time to send one request.
- [ ] **Serve large files and ranges.** `static_files` holds each response in memory, so it passes on files over `max_file_bytes` (64 MiB) and answers no `Range` header, which video and resumed downloads need. PR #53 added `HttpRangeResult` to parse a range, and the stream handler from PR #47 can send such files in pieces; `static_files` uses neither yet.
- [ ] **Put it on the internet.** A web app built with `c-web-apps`, served from its own binary with a certificate from Let's Encrypt.

## Feature ideas

### Worth doing soon

- **URL parsing:** `mc/net/url.h` on curl's URL API, which is already compiled in, to parse, build and normalise URLs. Percent decoding landed on its own in PR #42.
- **WebSocket client:** curl supports it; it is one flag in `tools/curl-config.sh`.
- **Signing in to Gmail and Microsoft 365 with OAuth:** both refuse passwords for most accounts; curl sends an OAuth token with `CURLOPT_XOAUTH2_BEARER`.

### Later

- **Footnotes and GitHub's alerts in Markdown.** md4c 0.6.0 parses both; `src/encoding/markdown.c` needs their HTML.
- **Brotli and zstd responses.** Each is another dependency, and gzip covers most APIs.
- **Property lists,** on libmc's Foundation direction, on the XML reader.
- **A response cache in the server,** for `Cache-Control: public` responses, as Thruster has, when a web app needs one.
- **WebSocket in the server,** for web apps that push updates. Server-sent events may need no more than the stream handler.
- **An XML tree,** when a project needs more than the stream. Writing XML landed in PR #50.
- **XML namespaces,** resolving prefixes to URIs as Go's `xml.Name.Space` does, when a project reads XML that mixes them.

### Not now

- **HTTP/3.** curl needs a QUIC stack and a TLS library that supports it. Revisit when an API a project calls needs it.
- **libssh2 on OpenSSL.** OpenSSL is a far bigger dependency than mbedTLS. Revisit if SSH is next and no libssh2 release builds with mbedTLS 4.
- **`sendfile` for static files.** Behind TLS, every byte goes through mbedTLS anyway. Revisit if a project serves large files over plain HTTP behind a proxy.

### Not doing

- **HTTP/2 without TLS (h2c).** Browsers speak HTTP/2 only over TLS, and the server offers it by ALPN.
- **libssh instead of libssh2.** It is LGPL, which complicates linking it statically into `libmc.a`.
- **Committing dependency sources.** Decided against on 24 October 2026; see [Where we are](#where-we-are).

## Open questions

None right now.

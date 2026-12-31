# Writing `.api` batch files

This is a guide for AI agents (and humans) writing `.api` files for the CommerceOS
API client. A `.api` file is a sequence of HTTP requests, one per logical entry,
that gets executed in order by `api <file>`.

## 1. Quick anatomy

```
METHOD URI [BODY] [> OUTFILE]
```

- `METHOD` is one of `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`.
- If the first token starts with `/`, `GET` is implied — `/people` is the same as `GET /people`.
- `URI` may be written **with or without its leading slash**, and with or without the `/api/v1` prefix — `GET api/v1/people`, `GET /api/v1/people`, `GET v1/people`, and `GET /people` all request the same thing. That makes a path copied out of a browser URL or a log usable as-is. In a `.api` file this needs an explicit method, because a bare line that doesn't start with `/` is an [include](#6-includes).
- A method needs a URI behind it. `DELETE` alone is an error (`DELETE needs a URI`), in a file, as arguments and at the prompt: it is not a request to `/`. So is a method with its body right behind it (`PUT {"a":1}`): the body is not sent to a path made of it.
- `BODY` and `OUTFILE` are optional. If both are present, `BODY` comes first; the `> path` suffix is parsed off the end. A ` >` inside a JSON string, inside brackets or inside the parentheses of a URI operator is not an outfile: `PUT /x {"a":"b > c"}` and `GET /x~where(name="a > b")` are sent as written.
- The `>` needs a blank in front of it, a space or a tab, and a path behind it. A `>` or `>>` that names no file (`GET /x >`) stops the batch before anything is sent: ``a `>` or `>>` needs a path to write to``. That holds for a plain line, a chain segment, an `assert` and a `sleep while`.
- A body starts on the request line. A `{` that starts a line of its own is a [describe block](#describe-block), which belongs at the top of the file.
- A line may hold several requests joined by `&&` / `||`, see [chaining](#5-chaining). Behind one of them a `(` opens a [group](#groups---): lines of their own, run when the chain reaches them.

```
# Smallest possible file
GET /about
```

## 2. Comments and blank lines

### Top-level (between requests)

```
# Lines starting with # are comments.
# Blank lines between requests are ignored.

GET /people~take(5)
```

### Behind a line

A ` # …` behind a request, a directive or an include is a comment to the end
of the line. The `#` needs a blank in front of it and counts only outside a
JSON string, brackets and the parentheses of a URI operator, like ` >`:

```
GET /people > /tmp/people.json   # a comment
shared/checks.api                # a comment
sleep 2                          # a comment
GET /people/com.x.id=A#1         # the `#1` is no comment: no blank in front
PUT /x {"note":"a # b"}          # the string is sent whole
```

A `#` that is no comment is part of the URI and is sent as `%23`: the line
above deletes `com.x.id=A#1`, and `GET /x~where(ref="a #1")` asks for that
text. A request has no fragment.

A bracket in the middle of a word is part of the URI and opens no body:
`GET /people/com.x.id=[A#1]` is one request, and its `#` is sent. One that
is never closed ends with its word: a `&&`, a ` >` or a ` #` behind
`GET /people/com.x.id=[A` is read as it is behind any other URI.

A `confirm` line has none: all of it is the question.

### Inside JSON bodies

Three comment styles are supported inside `{}` / `[]` bodies and stripped before
the request is sent. They are string-aware — markers inside `"..."` are kept verbatim.

```
PUT /things {
  // JS-style line comment
  "name": "Alice",
  # shell-style line comment
  "url": "https://heads.com",   // tail comment
  /* block comment
     spanning lines */
  "keep": "// not a comment, inside string"
}
```

Commented-out brackets are correctly ignored by the body parser, so this works:

```
PUT /things {
  "a": 1
  // }       ← does NOT end the body
}
```

## 3. Bodies

### Inline JSON

```
PUT /people/com.mi6.id=007 { "name": "James Bond" }
POST /people [{ "name": "Alec Trevelyan" }]
PATCH /people/com.mi6.id=007 { "rank": "Commander" }
```

### Multi-line bodies (objects and arrays)

A body whose `{` or `[` isn't closed on the same line continues onto subsequent
lines until brackets balance:

```
PUT /people [
  {
    "identifiers": { "com.mi6.id": "006" },
    "name": "Alec Trevelyan"
  },
  {
    "identifiers": { "com.mi6.id": "007" },
    "name": "James Bond"
  }
]
```

Nested objects/arrays inside a body just extend the depth — no special syntax.

### Raw newlines in JSON strings

Strict JSON doesn't allow real newlines, tabs, or carriage returns inside string
literals — but `.api` files do. The client auto-escapes them on send:

```
PUT /people/com.mi6.id=006/addresses/main {
  "line1": "Janus Syndicate HQ",
  "line2": "
    Entrance through black door between
    the two demonic face symbols
  ",
  "postalCode": "40502"
}
```

The `line2` value above is sent as `"\n    Entrance through ...\n  "` — useful for
PEM contents, multi-line descriptions, etc.

### File bodies (`@`)

```
# Single file — content-type auto-detected by extension
PUT /sync-webhooks @webhooks/main.json
PUT /upload      @data.csv
PUT /events      @log.ndjson

# Glob: all matching .json files combined into a single JSON array
# (objects → element, arrays → flattened)
PUT /people @people/*.json

# Glob of .ndjson files: concatenated as one NDJSON stream
PUT /events @events/*.ndjson

# X-Request-Map header via ~map(type) suffix on a file body
PUT /sync-webhooks @data.csv~map(com.heads.csv-product)

# The text of a file as one JSON string, via the ~string suffix
PUT /templates/com.foo.id=123/text @template.receipt~string
```

An `@file` body takes two functions, `~map(type)` and `~string`. Any other
(`@backup~old(1)`) is an error and the request is not sent: `unknown body
function ~old(1)`.

**`@file~string` sends the text of the file as one JSON string**, which is
what a member that holds a text takes: the text of a template, a
description. Without it a file is sent as the bytes it holds, and a text
that is no JSON is answered with a parse error.

- Every character of the file is in the string: its line endings as they
  are (`\r\n` too) and its last newline. Only a byte order mark is left out.
- It is sent as `application/json` whatever the file is called: a `.csv` or
  an `.ndjson` sent this way is a string, not rows.
- It takes one file. A glob (`@*.receipt~string`), a file that is not UTF-8,
  and `~string` beside `~map(…)` are errors, and the request is not sent.
- To read the text back as it was sent, ask for it as
  [plain text](#4-output-to-file--path), with `.txt` behind the path: `GET
  /templates/com.foo.id=123/text.txt > template.receipt`.

A name that holds `*`, `?` or `[` is a glob, unless a file has exactly that
name: `@export[1].json` is that file when it is there. A file that is there
and can't be read (a directory, no permission) is `could not read <path>: …`.

Globs are processed in **sorted order** and skip OS junk (`.DS_Store`,
`Thumbs.db`, `desktop.ini`, `._*`). `.njson` counts as NDJSON too, and the
extension is read in any case, as an outfile's is: `@ROWS.CSV` is sent as
`text/csv`. Empty match sets and invalid JSON (`invalid JSON in <file>: …`)
are hard errors: the run exits non-zero and the request is not sent.

A UTF-8 byte order mark in front of a file body is not sent: not of a single
file that is text (UTF-8 throughout, whatever its extension), and not of any
file of a glob. A file that is not text is sent as the bytes it holds.

A number in a combined glob body is sent with the digits its file has
(`12345678901234567890123`, `0.10`), as a single `@file` is sent byte for byte.

## 4. Output to file (`> path`)

Append `> outfile` to write the response body to a file instead of stdout. The
client parses the redirect itself; no shell is involved in a `.api` file.

```
GET /people > people.json                # Accept: application/json
GET /events~map(com.heads.csv) > out.csv # Accept: text/csv
GET /events~map(com.heads.sql) > out.sql # Accept: application/sql
GET /events > stream.ndjson              # Accept: application/x-ndjson
GET /people >> people.json               # append (see below)
GET /people > clipboard                  # system clipboard, case-insensitive
```

- The extension drives the `Accept` header as above; anything else asks for JSON.
  It is read in any case (`out.CSV` is a CSV file), and `.njson` is NDJSON too.
- **`.txt` behind a path asks the server for plain text**: `GET
  /templates/com.foo.id=1/text.txt > template.receipt` holds the string as
  the text it is, no quotes around it and a newline where the string has
  `\n`. It is what [`@file~string`](#file-bodies-) sent, byte for byte,
  when the text ends in a newline: the server ends every answer in one, so a
  text without a newline at its end comes back with one. The
  suffix is the server's, as `.json`, `.csv`, `.ndjson` and `.sql` are, and
  wins over the `Accept` an outfile's extension asks for. The server answers
  plain text for a string only: anything else (an object, a list, a number)
  is `406 not acceptable`. The outfile's own name asks for nothing here: `>
  people.txt` asks for JSON.
- **An answer that is plain text (`Content-Type: text/plain`) is written as
  it came**, whatever the outfile is called: a text that could be read as
  JSON is not laid out as JSON, and `>>` adds each answer as text, not as an
  element of an array, a row or a line of NDJSON. `--export` leaves it
  unchanged, as it leaves every answer that is not JSON.
- An outfile that can't be written (a directory that doesn't exist, a file
  that is read-only, a full disk) is reported as `Error writing to <path>: …`,
  with `--stream` as without. For a single request and
  under `-f` that is exit 1; a chain stops there; a plain batch line is
  reported and the next line runs, as after a failed request.
- `~/` expands to the home directory (on Windows `~\` does too).
- `>> file` appends by content: JSON is spliced into one array, `.ndjson`/`.njson`
  targets get one compact object per line, `.csv` appends drop the duplicate
  header row, anything else is text-appended. An addition to a `.csv` whose
  first line is not the file's header row (another `~map`, or an answer
  that is no CSV) is added whole, with a warning on stderr: `warning: the
  first line of the response is not the header row of rows.csv: it was
  appended too`. A byte order mark in front of the target stays there, and
  what is behind it is added to as if it were not. (A target that holds
  nothing but the mark is written anew, without it.) An empty answer adds
  nothing to a `.csv` and is not warned about. `>> clipboard` is rejected
  when the line is read, before anything is sent. A target that is not UTF-8
  (a CSV saved as Latin-1) keeps its bytes and gets the addition behind them,
  and one that is not a regular file (a fifo, `/dev/stdout`) is written to
  as `>` writes to it.
- **An error is written by `>` and never appended by `>>`.** Without `-f`, a
  `> file` holds whatever was answered, a 404's body too, so check the status
  (or run with `-f`) before trusting the file. A `>> file` collects answers,
  and a non-2xx body is not one: the file is left as it was, whatever its
  format, and one that is not there is not created. The body goes where it
  would have gone without the redirect (stdout; nowhere in silent batch mode, where
  the status line says what happened), and `>> people.json (not appended)`
  stands on stderr in the place of the size line. The batch carries on as
  after any failed request. Under `-f` neither `>` nor `>>` gets an error:
  see [fail-fast](#stopping-at-the-first-failure--f---fail-fast). The one
  error `-f` lets through is a "no" that was asked for, the 404 of a chain
  segment with another after it (`GET /x > f.json || …`): that is written by
  `>` as without `-f`, and not appended by `>>`.
- **Numbers are written as they came.** A JSON body that is indented, turned
  into NDJSON lines or rewritten by `--export` keeps every number's digits:
  `12345678901234567890123` and `0.10` are not rounded to what a double holds.
  Only an exponent's spelling is made uniform (`1E2` and `1e2` are written
  `1e+2`).
- A `.ndjson`/`.njson` target holds one compact JSON value per line, after
  `>` and after any number of `>>`: a single record is one line, and a list
  is one line per element. Other JSON targets are indented by `>`; a `>>`
  splices each answer in as it is laid out, between the `[`, `,` and `]` of
  the one array, without laying the whole out again. Not under
  `--stream`, where a `> file` of either kind holds the bytes the server
  sent (see below).
- Under the status line the client prints the target and the size written, on
  stderr: `> people.json (47.1 KB)`, `>> people.json (+1.2 KB)`. `-s` suppresses it.

### Always pipe GET responses to a file

In silent batch mode (`-s`) response bodies are not printed at all, and without `-s` stdout is
pretty-printed and colored; neither is meant to be parsed. To read data back,
write it to a file and read the file:

```
GET /people~where(active=true)~with(com.heads.*) > /tmp/active-people.json
```

Use `/tmp/` with a distinct name per step so a batch leaves an audit trail, and
match the extension to the format you want (`.csv`, `.sql`, `.ndjson`).
Re-running the batch overwrites the files.

### Streaming large exports (`--stream`)

Off unless asked for, via `--stream` or `API_STREAM=1` (`--no-stream`
overrides both), or for some requests of a file by a
[`"stream"` in a `set` line](#set-object). With it, a response bound for `> file` is written as it
arrives instead of being held in memory first:

```sh
api --stream -s export.api
```

- A streamed `> file.json` holds the server's bytes verbatim, not pretty-printed.
  Parse it rather than eyeballing it, or drop `--stream`. A streamed
  `> file.ndjson` is verbatim too: it holds one value per line only if that
  is how the server sent it. A list that arrives as one JSON array stays one
  array; it is rewritten to lines only when buffered.
- A streaming response sends its status line before the body exists, so a `200`
  can still carry an error inside the payload. Check the content.
- `>> file`, `> clipboard`, and any non-2xx response buffer even with `--stream`.
  A request whose answer is read whole whatever happens does not ask the
  server to stream at all: a `>> file`, a `> clipboard`, an `assert` and a
  `sleep while` poll. An error then arrives as a status and not inside a `200`.
- A streamed outfile gets its name only when the body has ended. A transfer
  that fails partway leaves the target as it was (the bytes went to
  `<file>.<pid>.part` beside it, which is removed), and ends the run with
  exit 1. The file keeps the mode the target had, and a target that is a
  symlink is written where the link points.
- A transfer that is interrupted leaves the target as it was too, and no
  `.part` file: ctrl+c or a `kill` (SIGINT, SIGTERM) during a batch, which
  still ends the run as an interrupted program ends (a shell reports 130
  for ctrl+c), and esc during the request at the prompt. A `kill -9` can't
  be answered and leaves the `.part` file behind.
- Two kinds of target are written as they stand, and are cut short by a
  transfer that fails or is interrupted: one that is not a regular file (`> /dev/null`, a
  fifo), and a file in a directory that no file can be created in.

## 5. Chaining

`GET /a && PUT /b {…}` runs the PUT only if the GET was truthy; `||` runs the
next request only if the previous was falsy. Mixed chains evaluate left to right
like a shell, so `GET /x && PUT /x {…} || POST /x {…}` is if-then-else.

```
# Create only if missing
GET /people/com.mi6.id=007 || PUT /people/com.mi6.id=007 { "name": "James Bond" }

# Delete only if there is something to delete
GET /people~where(givenName=Test)~count && DELETE /people~where(givenName=Test)
```

- Truthy: a 2xx whose body is not `false`, `null`, `0`, or `""`. `[]` and `{}`
  are truthy, so condition on a `~count` or a single item, never on a list.
- Falsy: those bodies, or a plain non-2xx such as 404. The rest of the chain is
  skipped quietly and noted as `↳ skipped 1 request`.
- Error: 401/403, 5xx, 408/429, or a timeout aborts the whole batch with exit 1.
  `||` never catches an error.
- `&&`/`||` inside a JSON string or body are not separators, and neither are
  they inside the parentheses of a URI operator: `GET /x~where(a=1||b=2)` is
  one request. Multi-line bodies work in any segment, and a `> outfile`
  belongs to the segment it follows.
- Every segment must be a request, a [group](#groups---) or, last in its
  chain, an [`exit`](#exit). Any other directive or an include in a chain
  (`GET /a && sleep 2`) is an error, not a step that is quietly dropped.
  Put it in a group.
- A chain is one line. A `&&` or `||` with nothing behind it (`GET /a ||`,
  with the write on the next line) stops the batch before anything is sent:
  ``a `&&` or `||` needs a request on both sides, on one line``. An `assert`
  or a `sleep while` whose request ends in one (`assert GET /a ||`) is
  refused the same way.

The same truthiness rule drives `sleep while` and `assert` below.

### Groups (`( … )`)

A `(` behind a `&&` or `||` opens a group: the lines under it, up to a `)`
on a line of its own, run when the chain reaches them and are passed over
when it does not. It is how one answer decides over several lines:

```
GET /about/env/==dev && (
  dev.api
  PUT /people/com.mi6.id=008 { "name": "Bill" }
  exit
)

GET /about/env/==production && (
  prod.api
) || (
  PUT /fallback { "env": "other" }
)
```

- **The `(` ends its line and the `)` starts one.** A ` # comment` may stand
  behind either. Behind the `)` the chain may go on, with a request or with
  another group: `) || (`, `) && PUT /x {…}`. Anything else there is an
  error.
- **The lines of a group are lines of a file.** Each runs as it does at the
  top level: a request that is answered with an error status is logged and
  the next line runs, `-f` stops at it, an `assert` that fails ends the run.
  What a line of a group answers does not decide whether the next one runs.
- **A group holds** requests, chains, includes, `sleep`, `sleep while`,
  `assert`, `confirm`, [`exit`](#exit) and groups of its own. Indentation
  is free; [`--format`](#laying-a-file-out---format-file) writes two blanks
  a level.
- **Not a `set` line, a `url` line, an `import` or a describe block.** They
  are read before anything is sent and can't depend on an answer, so in a
  group each stops the batch before anything is sent: ``a `set` line can't
  stand in a group``. An included file is read the same way whether its
  group runs or not: its imports are fetched and its `url` lines are part
  of the gate.
- **To the chain it stands in, a group is what the last request it sent
  answered**, by the chain rule: in `A && ( … ) || ( … )` the second group
  runs when `A` answered "no", and also when the last request of the first
  group did. A group that sent no request is a "yes". One whose last
  request got a status that is never an answer (a 500 on a plain line,
  which a batch carries on past) is neither: what is left of the chain is
  passed over.
- **A group that is passed over is said**, as a request is: `↳ skipped 1
  group`, `↳ skipped 1 request and 1 group`.
- **The `-p` preview lists a group's lines** indented under `&& (`, and
  counts their requests. [`--asserts`](#listing-a-files-assertions---asserts-file)
  lists a `PUT /assert` of a group, whether or not a run would reach it.
- **What stops the batch** (exit 1, before anything is sent): a group that
  is never closed (``a group is never closed: a `)` on a line of its own
  closes it``), a `)` with no group open, and a `(` that is not behind a
  `&&` or `||` or does not end its line (`GET /a && ( GET /b )`).
- At the prompt a group is pasted, or typed over several lines (`ctrl+n`),
  and runs as it does in a file. As an argument it is several lines in one
  quoted argument.

## 6. Includes

A line that isn't a comment, isn't blank, and doesn't start with a method or `/`
is treated as an **include**: the named file is loaded and its requests are
inlined at that point. A `/path` that ends in `.api` is an include too — that
suffix is what tells `/tmp/seed.api` from a URI.

```
# parent.api
GET /about

shared/seed-people.api
shared/seed-products.api

PATCH /people/com.heads.foo=123 { "name": "after seeds" }
```

- Paths resolve **relative to the file doing the including**.
- `~/path/file.api` and absolute paths work, as long as the file is named
  `.api` (any case).
- Glob includes work: `shared/*.api` includes all matching files in sorted order.
- Recursive includes are supported. Loops are detected and reported as errors.

### Imports (`import git`, `import dir`, `import archive`)

`import <kind> <alias> <json>` makes `.api` files that live somewhere else
includable under an alias, as if the alias were a directory next to the file:

```
import git cl {
  "url": "https://github.com/Polyjuice/cloddy",
  "ref": "2.1.0"
}

cl/sv.api
cl/seeds/*.api
```

There are three kinds. Whichever one an alias comes from, it is used the same
way, so a batch can swap one `import` line for another and keep its includes.

| Kind | Where the files come from | Keys |
|---|---|---|
| `git` | a git repository | `url`, optional `ref` and `path` |
| `dir` | a directory on this machine, used where it is | `path` |
| `archive` | a downloaded `.tar.gz`, `.tar` or `.zip` | `url`, optional `sha256`, `token_env`, `path` |

The JSON may also come from a file, read exactly like a request's `@file` body
(so the path is relative to the **working directory**, and `~/` expands):

```
import git cl @cloddy.json
```

#### `import git`

| Key | |
|---|---|
| `url` | required. `https://…`, `ssh://…`, `git@host:path`, or `file://…` |
| `ref` | optional. A tag, a branch, or a full 40-character commit SHA. Without it, or as `"auto"`, [the release that fits the COS](#a-ref-that-follows-the-cos-ref-auto-or-no-ref) |
| `path` | optional. A subdirectory of the repository for the alias to stand for |

- Fetching uses the `git` on the `PATH` and your normal git credentials; it
  never stops to ask for a password.
- A remote that goes quiet does not hang the batch: a transfer of less than a
  byte a second for a minute, an ssh connection that is not made in 30
  seconds, or any one git command that takes more than five minutes, is given
  up on. A git command that has ended is not waited for because something
  it started still runs (an ssh connection kept open for the next one). (An ssh command of your own, in `GIT_SSH_COMMAND`, `GIT_SSH` or
  git's `core.sshCommand`, is used as it is.)
- A `\` in a `url` is refused, here and for an archive: it is a `/` to one
  URL parser and part of the host to another.
- A commit SHA already in the cache needs no network. A tag or a branch costs
  one `git ls-remote` per run and is fetched only when it points at a new
  commit. A branch is therefore looked up again on every run: pin a tag or a
  SHA when the batch must be repeatable.

##### A ref that follows the COS (`"ref": "auto"`, or no `ref`)

```
import git cos { "url": "https://github.com/ByHeads/cos-config" }
```

An `import git` line with no `ref`, or with `"ref": "auto"`, takes the
release of the repository that fits the COS the run is connected to. It is
for a configuration that has a branch for each COS release: the line stays
as it is when the COS is updated.

- **A release is a branch or a tag named as a version**: `v26.2.7` or
  `26.2.7`, of two numbers or more, and the same behind `release/` or
  `pre-release/`. Versions are compared number by number: `v26.2.10` is
  above `v26.2.9`.
- **The COS is asked which release it is based on**: one `GET /about` a
  run, before the import is fetched, and so before the `url` gate. Its
  `cos-base-version` is the version, which a build from `develop` or a
  feature branch has too. A COS from before that member is its
  `cos-tag-version`, which only a release build has.
- **The highest release that is not above the version of the COS is
  taken**: a COS based on `26.2.9` gets `v26.2.7` where that is the newest
  at or below it.
- **A repository without releases is its default branch** (`main`), and
  the COS is not asked: such an import needs no connection.
- **A COS that says no version, or is older than every release, takes the
  branch `legacy`**, and nothing else. A repository with releases and no
  `legacy` branch can't be used with such a COS, and the batch stops before
  anything is sent: `import <url>: this COS does not say its version, and
  the repository has no `legacy` branch: the configuration can't be used
  with this COS`. A `legacy` branch is a configuration that uses no
  `PUT /assert` and nothing else an older API lacks.
- **The log says what was taken and why**: `import cos
  https://github.com/ByHeads/cos-config auto → v26.2.7 (cb8bfda, COS
  26.2.9)`, or `auto → main (cb8bfda, no releases)`, `auto → legacy
  (78cbf6e, COS says no version)`.
- **`-p`, `--imports` and `--asserts` ask the COS too**, where the
  repository has releases, with the connection the command line names
  (`-c`, `-b` with `-k`, `-t`, or the default connection): `api -c staging
  --imports file.api`. Without one it is an error that says so: `its ref is
  `auto`, which goes by the version of the COS: there is no connection to
  ask. Give one (-c, -b, -t), or write a `ref``. A file with no such import
  needs no connection, as ever.
- **Under `--offline-imports` the COS is still asked**, since it is no
  remote of an import, and what `auto` chose for that version on this
  machine is what runs. A version nothing was chosen for here is `… auto is
  not in the cache`. A remote that gives no answer is stood in for the same
  way.
- An editor's completion asks nobody: behind an alias of such an import it
  offers what `auto` chose last.
- An imported file may leave out its `ref` too, and goes by the same COS.
- To run another ref than the one that fits, write it: `"ref": "main"`. A
  branch that is itself called `auto` can't be named.

#### `import dir`

```
import dir cl { "path": "../cloddy" }
```

| Key | |
|---|---|
| `path` | required. The directory: relative to the file that declares it (like an include), `~/…`, or absolute |

- Nothing is fetched, copied or cached; the files are read where they are, so
  an edit shows up on the next run. This is the kind to use while writing
  files that others will `import git`: point the alias at your working copy.
- At the prompt and in one-shot arguments, a relative `path` is relative to
  the working directory.

#### `import archive`

```
import archive cl {
  "url": "https://example.com/releases/cloddy-2.1.0.tar.gz",
  "sha256": "9f2c…"
}
```

| Key | |
|---|---|
| `url` | required. `https://…` or `file:///…`. Plain `http://` only for `localhost`/`127.0.0.1`/`[::1]`. A `file://` url names a file of this machine: its path may hold a blank, `%20` and the like are decoded, and `file://host/…` is refused |
| `sha256` | optional. The archive's SHA-256, 64 hex characters |
| `token_env` | optional. The **name** of an environment variable whose value is sent as `Authorization: Bearer …` |
| `path` | optional. A subdirectory of the archive for the alias to stand for |

- Needs no `git`. The format is told from the content, not from the name.
- **With `sha256`** the archive is pinned, like a commit: a download whose
  hash differs is an error, and once it is in the cache a run needs no
  network (and no token). **Without it** the URL is treated like a branch:
  downloaded on every run, with the hash it had printed in the log.
- An archive that holds exactly one directory at its top (`cloddy-2.1.0/…`,
  the way release tarballs are packed) starts inside that directory, so
  `cl/sv.api` is `cloddy-2.1.0/sv.api`. `path` applies below it. What a file
  manager leaves beside that directory does not count: a name that starts
  with a dot (`.DS_Store`) and `__MACOSX`.
- The token goes only to the archive's host. The client's own API key is
  never sent there, and the token is never sent to the API. Keep the token
  itself out of the file: `token_env` takes a variable name, and a missing
  variable is an error.
- A redirect is followed to another host over `https` (a release is served
  that way). Onto this machine (`localhost`, `127.0.0.1`) only when the `url`
  itself names this machine: otherwise `redirected to this machine`.
- Only files and directories are unpacked. Links are skipped, an entry named
  outside the archive (`../x`) is an error, and so is an archive that unpacks
  to more than 1 GB or to more than 100,000 files and directories. A download
  of more than 1 GB is refused too (`the archive is larger than 1 GB`), on
  its `Content-Length` or when that much has arrived.

#### Rules for every kind

- **Resolved before anything runs.** Every import is fetched while the file is
  read, ahead of the `url` gate, the `-p` preview and the first request. A bad
  URL, a missing ref, a wrong hash or a failed login stops the batch with exit
  1 and nothing sent.
- **The log says what was used.** In silent batch mode each import prints one line,
  and `-p` lists it above the requests:
  `import cl https://github.com/Polyjuice/cloddy 2.1.0 (a1b2c3d)` for git,
  `import cl https://example.com/cloddy.tar.gz (sha256 9f2c1ab)` for an
  archive, `import cl /Users/me/Source/cloddy` for a directory.
- **Cached by content.** Git checkouts and unpacked archives live in
  `~/.cache/api/imports` (override with `API_IMPORT_CACHE`), keyed by commit
  or by SHA-256. If a remote gives no answer at all (its name does not
  resolve, nothing accepts the connection, it times out, or a `file://` path
  is not there), the copy that a tag, a branch or an unpinned archive URL
  last resolved to is used, and the log line says `cached copy: remote
  unreachable`. A remote that answers is taken at its word: a `404` or a
  `401` for an archive, a refused login or a missing repository for git, or
  any other failure, stops the batch with `could not reach import …` and the
  reason, cached copy or not.
- **`--offline-imports` fetches nothing**: a run with it asks no remote for
  an import, and runs what the cache of this machine holds. `api -s
  --offline-imports seed.api`, or `API_OFFLINE_IMPORTS=1` in the environment
  (`1`, `true`, `yes` or `on`), for a script that runs the client many times.
  - **An `import git` whose `ref` is a commit** is the checkout of that
    commit. **A tag or a branch is the commit it last resolved to on this
    machine**, wherever it points on the remote today. **An `import archive`**
    is the unpacked archive of its `sha256`, or without one the archive its
    url last served here. An `import dir` is used where it is, as ever.
  - **No remote is contacted**: no git is started and nothing is downloaded,
    so it works without a network and with a login that has lapsed. A
    `token_env` is not read, and one that is not set is no error.
  - **An import the cache does not hold ends the run**, exit 1, before
    anything is sent: `import cos: https://github.com/ByHeads/cos-config
    v26.2.6 is not in the cache, and --offline-imports fetches nothing`.
    That is a ref that was never fetched here, a checkout that was removed
    from the cache, and every git or archive import of an empty cache. The
    first such import is named. Set by the variable, the message names
    `API_OFFLINE_IMPORTS`.
  - **It holds for every way a file is read**: a run, `-p`, `-m`,
    `--imports`, `--asserts`, the prompt, and the imports of imported files.
    Only the imports: the requests of the batch are sent as always.
  - **The log says so**: `import cos https://github.com/ByHeads/cos-config
    v26.2.6 (c2a9140, offline)`. Nothing is warned of: it was asked for.
  - **The cache is left as it is**, but for the mark that a checkout was
    used: no ref is recorded anew and nothing is cleared out.
  - To fill the cache ahead of time, run `api --imports <file>` once
    without the switch.
- **The cache cleans up after itself.** Every run that uses a checkout or an
  unpacked archive marks it used. A run that fetches something new then
  removes the ones last used more than 30 days ago, so a branch that moves
  every day doesn't leave a copy per commit behind. Nothing is lost: a pruned
  commit or archive is simply fetched again the next time it is asked for.
  Only what the client marked as its own is removed (the `<name>.used` file
  beside a checkout): anything else in the directory is left alone, whatever
  it is called, and so is a checkout from a version that wrote no marker
  until it is used again. The whole directory is safe to delete at any time.
- **A ref is looked up once per run, and once per line at the prompt.** A
  batch that imports the same branch in several files asks the remote once
  and runs them all against the same commit. An interactive session can
  outlast a push, so there every line asks again: type the `import` line
  again to get the new commit. An alias keeps the commit it was bound to
  until then.
- **An alias belongs to the file that declares it**, from that line down. An
  included file doesn't see it and declares its own; an imported file may
  import too. Declaring an alias twice in one file is an error, and so is an
  alias that names a real file or directory next to the `.api` file, since
  `cl/sv.api` could then mean either.
- **An imported file stays inside its import.** Its includes and its `@file`
  bodies resolve relative to the imported file itself, and one that points
  outside (`@/etc/hosts`, `@~/…`, `../../x.api`) is an error, by what the
  line says: it is refused before anything is looked up, whether a file is
  there or not (`include leaves the import: …`). So is a pattern that the
  directory above matches (`.*/x.api`, `.?/data/*.json`), and a `..` behind
  a `**` (`a/**/b/../../x.api`): a `**` stands for any number of
  directories, so what the `..` leads to is not known from the line. Its own
  `import dir` may only name a directory inside the same import. Symlinks in
  a repository or an archive are not followed. In an `import dir`, whose
  files are used where they are, a link is followed only when it stays
  inside the directory: an include or an `@file` through a link that leads
  out of it is an error. `path` only says where the
  alias starts: the boundary is still the whole repository or archive, so a
  file under `path` may include or send a file above it.
- **An `@file` of an imported file is looked for in two places**: next to
  the file, and where it is not there, from the top of the import, the
  directory its alias stands for. So a file that is written to be run from
  the top of its repository (`PUT /stores @common/entities/stores.json` in
  `test/config.api`) is imported as it is, and a file that names its bodies
  from where it is runs as ever.
  - **Next to the file wins.** The file from the top is read only where
    there is none next to the file.
  - **A pattern goes the same way**: where it matches no file next to the
    file, it is matched from the top. The matches of the two places are
    never put together.
  - It holds for every `@file`: of a request, of a chain segment, of an
    `assert` and a `sleep while`, with `~string` and `~map(…)`, and of a
    `set` and an `import` line. Not for an include, and not for the
    `"path"` of an `import dir`: both are relative to the file they stand in.
  - **The place is chosen when the file is read**, before the `-p` preview
    and the first request. The log names the body as its line wrote it.
  - **A body that is another file in each place is warned of**, on stderr,
    under `-s` too, once for its line: `warning: import shade:
    `@data/both.json` is test/data/both.json, next to the file that names
    it, and not data/both.json, which a run of that file from the top of its
    import reads`. The line sends other data when its file is run by its
    path. The request is sent, with the file next to its file. Nothing is
    said where the two hold the same bytes, and nothing of a pattern.
  - **A body that is in neither place fails at its line**, naming both:
    `File not found: …/test/common/a.json (nor from the top of its import:
    …/common/a.json)`.
  - The wall is where it was. A path that leaves the import from the file's
    directory is refused, and nothing is tried from the top for it. One
    that leaves it from the top (`@../x.json` in a file one directory down)
    has the one place. With `path` on the import line the top is that
    directory and the wall still the whole repository.
- **An imported file imports only from where it came from.** A file fetched
  from a host (`import git`, `import archive`) may itself import from that
  host and no other, and not from this machine (`file://`, `localhost`):
  `a file imported from github.com can import only from github.com, not …`.
  Nor may its `url` hold a user or a password (`https://user@host/…`,
  `ssh://git@host/…`); `git@host:path` is fine.
  No imported file may name a `token_env`, whatever it came from: a token is
  named by the file that is run. Imports are fetched while the file is read,
  before `-p` shows anything, so this is what keeps a token and a request of
  yours from going where a third party's file points. Files of this machine
  (an `import dir`, a `file://` or loopback URL) are your own and may import
  from anywhere.
- **An imported `url` line can only narrow.** The `url` lines of an import
  form a gate of their own that must pass *as well as* yours. An import can
  refuse to run somewhere; it can never add an environment to your allowlist.
- **Circular imports are an error.** An import that leads back to a file
  already being read is reported as `include loop detected`.
- **`> outfile` in an imported file is not restricted** and writes where it
  says, relative to the working directory. Read an import with `-p` before
  running it for the first time: it sends requests with your credentials.

## Describe block

A file may open with one JSON object that says what the file is. It is never
sent. It is there for people and for tools that list or run `.api` files:

```
# Catalog seed
{
  "title": {
    "sv-SE": "Katalog",
    "en-US": "Catalog"
  },
  "description": {
    "sv-SE": "Innehåller x y z och andra intressanta saker, se till att köra bananer också."
  },
  "docsLink": "https://link-to-docs.com"
}

PUT /products @products/*.json
```

| Member | |
|---|---|
| `title` | an object of texts by locale: `{ "sv-SE": "…", "en-US": "…" }` |
| `description` | the same, for a longer text |
| `docsLink` | a string, an `http://` or `https://` link |

All three are optional. A locale key is a language with an optional script
and region (`sv`, `sv-SE`, `zh-Hans-CN`), read in any case: `sv-se` is `sv-SE`.

**Where it goes.** Before the file's first request, import, include or
directive. Only comments, blank lines and `url` lines may stand above it, and
a file has one. It is written like a body: it may span lines, hold `//`, `#`
and `/* */` comments, and have raw newlines in its strings.

**What stops the batch** (exit 1, before anything is sent):

- a `{` that starts a line after the first request, import, include or
  directive: `a describe block must come before the first request`. Directly
  under a `PUT`, `POST` or `PATCH` that has no body the message adds `(a body
  starts on the request line)`, since that is what it most likely was;
- a second describe block in the same file;
- a line that starts with `[`: `a describe block is a JSON object, not an array`;
- JSON that can't be read (`invalid describe block: …`), or a block that is
  never closed.

**What is only a warning** (stderr, and the batch runs): anything in the block
that is not the shape above. One line each, naming the place:

```
warning: describe block: title/sv_SE is not a locale
warning: describe block: description is not an object of texts by locale, like { "sv-SE": "…" }
warning: describe block: docsLink is not an http(s) link
warning: describe block: owner is not a member of a describe block (title, description, docsLink)
```

A member the client does not know is warned about and kept, so a file written
for a later version still runs. A locale written twice (`sv-SE` and `sv-se`)
keeps the first.

**It is the file's own.** A describe block in an included or imported file is
checked (its warnings say `describe block in shared/users.api: …`) and
otherwise left alone: it describes that file, not the batch that includes it.

### Reading it: `--describe <file>`

```sh
api --describe catalog.api          # indented
api -r --describe catalog.api       # on one line
```

Prints the file's describe block on stdout as JSON, or `null` when the file
has none, and exits 0. Nothing is sent and no connection is needed. Includes
are not opened and imports are not fetched, so it is quick and works offline;
`-` reads the file from stdin. Locale keys are printed in one spelling
(`sv-SE`), whatever case the file has them in. Shape warnings go to stderr,
still with exit 0; a block that would stop a run (out of place, invalid) is
`error: …` on stderr with exit 1 and nothing on stdout.

### Showing it before a run: `-d`

`-d` (`--describe-first`) prints the block of the file being run, on stderr,
before anything is sent or asked, so above the `-p` preview when both are
given. The file has been read by then: its imports are fetched and its `url`
gate has passed, and a run that stops at one of those prints no block.

```sh
api -spd catalog.api
```

```
Katalog
Innehåller x y z och andra intressanta saker, se till att köra bananer också.
https://link-to-docs.com

Preview — 1 request | PUT [http://localhost:5000]
  PUT /products @products/*.json
Run? [Y/n]
```

- Each text is shown in the reader's locale, from `LC_ALL`, `LC_MESSAGES` or
  `LANG`: that locale's text, else one in the same language, else English,
  else the first the file has. `title` and `description` are picked
  separately, so a file with an English title and only a Swedish description
  shows both.
- It works without `-p` too (`api -sd catalog.api`), and for a file named as
  a one-shot argument (`api -d catalog.api`).
- A file without a describe block prints nothing for it. A block in an
  included file is not printed.
- It has no effect at the interactive prompt.

### At the prompt and as an argument

A pasted file that opens with a describe block runs as the file would, with
the block read and not sent. A JSON object pasted alone is a body, as before.
A describe block as the whole of a typed line or of the arguments
(`api '{"title":{}}'`) would send nothing and is an error.

## Listing a file's assertions: `--asserts <file>`

```sh
api --asserts seed.api
```

Prints the body of every `PUT /assert` the file sends, in the order it sends
them, as one JSON array on stdout. Nothing is sent and no connection is needed.

```
# seed.api
PUT /assert { "api/v1/people~count": { "is": 3 } }
PUT /people/com.mi6.id=008 { "name": "Bill" }
PUT /assert {
  "api/v1/people~count": { "is": 4 },
  "api/v1/people/com.mi6.id=008/givenName": { "is": "Bill" }
}
```

```json
[
  {
    "api/v1/people~count": {
      "is": 3
    }
  },
  {
    "api/v1/people~count": {
      "is": 4
    },
    "api/v1/people/com.mi6.id=008/givenName": {
      "is": "Bill"
    }
  }
]
```

- **One element per request, each exactly as it is written** (comments
  stripped, members in their order). They are not merged into one object: two
  requests may assert the same path, and an object holds one value per key.
  Each element can be sent back as it is with `PUT /assert`.
- **Includes and imports are followed**, since the question is what a run
  asserts. An import that is not in the cache is fetched, and one that can't
  be is an error.
- A `PUT /assert` in a `&&`/`||` chain is listed, whether or not the chain
  would reach it. An `@file` body is read, as the bytes a run sends: a
  comment in such a file is not stripped, and is `error: the body of `PUT
  /assert` is not JSON`.
- The endpoint is recognised however it is written: `/assert`, `v1/assert`,
  `/api/v1/assert`.
- The `assert` keyword is not listed: only `PUT /assert` requests are.
- A file that asserts nothing prints `[]`. `-r` prints the array on one line.
- A body that is not JSON, or anything that would stop the file from being
  read (a missing include, a misplaced describe block), is `error: …` on
  stderr with exit 1 and nothing on stdout.

## Listing a file's imports: `--imports <file>`

```sh
api --imports svenska.api
```

Prints one object for every `import` line a run of the file reads, as one
JSON array on stdout, with the directory each alias stands for. Nothing is
sent and no connection is needed. It is for a tool that has to read an
imported file itself: `<directory>/sv.api` is the file `cl/sv.api` includes.

```
# svenska.api
import git omnium { "url": "https://github.com/ByHeads/cos-integration-omnium", "ref": "1.0.0" }
omnium/omnium.api
```

```json
[
  {
    "file": "/Users/me/cos-config/svenska.api",
    "alias": "omnium",
    "kind": "git",
    "directory": "/Users/me/.cache/api/imports/…/a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
    "url": "https://github.com/ByHeads/cos-integration-omnium",
    "ref": "1.0.0",
    "commit": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
  }
]
```

| Member | Holds |
|---|---|
| `file` | the file that declares the import, as an absolute path. For an import declared in an imported file that is a path in the cache. `null` when the file was read from stdin |
| `alias` | the alias |
| `kind` | `"git"`, `"dir"` or `"archive"` |
| `directory` | the absolute directory the alias stands for: with `path` applied and, for an archive, inside its one top directory |
| `url` | `git`, `archive`: the URL as written |
| `ref` | `git`: the ref as written, and `"auto"` where the line has none |
| `resolved` | `git`: the ref an `auto` ref turned out to be (`"v26.2.7"`, `"main"`). Absent for a ref that is written |
| `commit` | `git`: the full commit the ref resolved to |
| `sha256` | `archive`: the hash of the archive that was used, whether or not the line pins one |
| `path` | the `path` key as written, where the line has one |
| `stale` | `true` when the remote could not be reached and a cached copy was used. Absent otherwise |
| `offline` | `true` for a git or archive import of a run under `--offline-imports`: no remote was asked, and it is what the cache holds. Absent otherwise. Never beside `stale` |

- **Every file the run reads is walked**: the file itself, the files it
  includes and the imported files it includes, to any depth. An alias belongs
  to the file that declares it, and `file` says which that is.
- The order is the order the lines are read in. A line reached twice, because
  its file is included twice, is listed once. An alias nothing includes from
  is listed too, since every import is fetched when its line is read.
- An import that is not in the cache is fetched, and one that can't be is an
  error. A checkout that is listed counts as used, so the cache does not
  clear it out under a tool that reads it. Under `--offline-imports`
  nothing is fetched: an import that is not in the cache is the error.
- No `url` gate is checked.
- `token_env` is never printed, and neither is a token.
- A file without imports prints `[]`. `-r` prints the array on one line, and
  `-` reads the file from stdin.
- Anything that would stop the file from being read (a missing include, a
  ref that does not exist) is `error: …` on stderr with exit 1 and nothing on
  stdout.

## Completing a file for an editor: `--complete <file>`

```sh
api --complete seed.api --at 42 < seed.api
```

Prints what can stand at a place of a `.api` file, as one JSON document on
stdout. It is what an editor asks on a keystroke: the plugins that
[`--install-editor`](#syntax-highlighting-and-completions---install-editor-editor) installs
are callers of it. Nothing is sent and no connection is needed.

- **The text is read from stdin**, as the editor has it, saved or not. `<file>`
  says where it is kept, which is what an include is relative to; `-` is a
  text that is kept nowhere yet.
- **`--at <bytes>` is the place**: the number of bytes of UTF-8 in front of
  the cursor. Without it the place is the end of the text.

```json
{
  "typed": "in",
  "items": [
    { "name": "include-nulls", "snippet": "include-nulls", "text": "include-nulls", "note": "setting" }
  ]
}
```

| Member | Holds |
|---|---|
| `typed` | the text in front of the cursor that an item takes the place of |
| `name` | what the item is called, and what `typed` is matched with |
| `snippet` | what is written, with stops for the cursor: `$1`, and `${1:true}` with a value to type over |
| `text` | the same for an editor without snippets |
| `note` | what kind of thing it is: `setting`, `method`, `directive`, `operator`, `file`, `directory`, … |

The items are not narrowed to `typed`, except paths, methods and directives:
an editor matches as it matches everywhere (`nulls` finds `include-nulls`).

| Where | What is offered |
|---|---|
| The start of a line | the methods, the directives, and what can be included: directories, `.api` files and import aliases. In a [group](#groups---) too |
| In `set { … }` | the settings the object does not have yet; behind a `:`, the values the setting takes |
| Behind `import` | `git`, `dir`, `archive` |
| In the object of an `import` | the keys of its kind; for an `import dir`, the directories its `"path"` may name |
| In a describe block | `title`, `description`, `docsLink`; in the first two, locales |
| Behind `url`, `sleep`, `assert`, `while`, `&&`, `\|\|` | `has` / `is`, `while`, `not`, the methods; behind `&&` and `\|\|` also `exit` |
| Behind a `~` of a URI | the operators the prompt completes |
| Behind `>` | `clipboard` (not behind `>>`) and paths |
| Behind `@` | paths; behind a `~` there, `map(` and `string` |

- In quotes that are typed already (`"in"`) a name is offered alone. Where
  nothing is quoted yet it is the member whole: `"include-nulls": true`.
- **`null` is the answer where the client has nothing to say**: in a
  request's body, in a comment, in a `confirm` line. An editor completes
  there as it does in any file. **`{ "uri": true }`** is the answer in a URI,
  whose endpoints and members are the server's to say and are not completed.
- **A path is completed from where a run reads it.** An include and the
  `"path"` of an `import dir` from the directory of the file. An `@file`
  body, the `@file` of a `set` or an `import`, and an outfile from the
  working directory, so an editor asks in the directory a run would start
  in (its project folder). A file can name it for editors with a comment,
  relative to itself, which a run does not read:

  ```
  # @basedir ..
  ```
- **Behind an alias (`cl/…`) it is the directory the alias stands for.** An
  `import dir` is read from its line. An `import git` or an `import archive`
  is read from the cache, where a run or `api --imports` left it, at the
  commit a ref last resolved to. **Nothing is fetched to complete**: an
  alias that was never fetched has nothing to offer until the file is run,
  or listed with `--imports`, once.
- An import line that can't be read, as one that is half typed, has no alias
  and stops nothing else from being completed.
- `-r` prints the document on one line. A file to run, a request or another
  document beside it is an error, as for `--imports`.

## Laying a file out: `--format <file>`

```sh
api --format seed.api            # the file laid out, on stdout
api --format - < seed.api        # the text from stdin, as an editor has it
api --format seed.api --expand   # a line for each member of every object and array
```

Prints a `.api` file laid out one way. Nothing is sent, no connection is
needed, and the file itself is not written to.

```
  PUT   /people   {"name":"Ann",          PUT /people {
"tags":[1,2]}   > out.json   # tail        "name": "Ann",
                                            "tags": [1, 2]
                                          } > out.json   # tail
```

- **A body is indented by two blanks a level**: of a request, and the object
  of a describe block, a `set` line and an `import`. A `"key": value` has one
  blank behind its colon, and a comma one behind it.
- **An object or an array that is written on one line stays on one line**,
  with the blank inside its brackets that it has or has not (`{ "a": 1 }`,
  `{"a": 1}`). One that spans lines gets a line for each member. `--expand`
  gives every one that holds something a line for each member.
- **A line starts in the first column**, and its words stand one blank
  apart: the method, the URI, the body, `>` and its file, `&&` and `||`, and
  the keywords of a directive (`sleep 20 while not GET /x`).
- **The lines of a [group](#groups---) are indented by two blanks a level**,
  a comment among them and the lines of a body too, and its `)` stands
  under the line that opened it (`) || (`).
- **Comments and blank lines stay.** A comment between requests is as it is
  written, and the blanks in front of a ` # comment` behind a line are kept:
  such comments are often lined up. In a body a comment keeps its line, or
  its place behind a member, and one blank line between members is kept.
- **Only blanks outside strings change**, so the file runs as it ran: a
  string, a number, a URI and the text of a comment are as they are written.
  A body that is no JSON (`PUT /x a  b`) is left alone, and so is one that
  can't be read as JSON (a trailing comma, a comment between a key and its
  value) and one that is never closed, with everything under it.
- The line endings of the file (`\r\n`) and a byte order mark stay.
- A file to run, a request or another document beside it is an error, as for
  `--imports`. `--expand` without `--format` is an error too.

## A language server for an editor: `--lsp`

```sh
api --lsp
```

Serves an editor that speaks the Language Server Protocol, on stdin and
stdout, until the editor says it is done. It is for an editor that the
client has no plugin of its own for: Rider and the other JetBrains IDEs,
through the plugin LSP4IJ. Nothing is sent to CommerceOS and no connection
is needed.

- **Completion** (`textDocument/completion`) is what
  [`--complete`](#completing-a-file-for-an-editor---complete-file) answers,
  as items that take the place of the text typed so far. An `@file` and an
  outfile are completed from the folder the editor has open.
- **Formatting** (`textDocument/formatting`) is what
  [`--format`](#laying-a-file-out---format-file) prints, as one edit of the
  whole text. The editor's own indent settings are not used: a `.api` file
  has one layout.
- The editor sends the whole text with every change, and the text it has is
  the text that is completed and laid out, saved or not.
- Anything else an editor asks for is answered with an error
  (`-32601`), and the session goes on.
- A request, a file to run or a document beside it is an error: `--lsp
  serves an editor and GET /people is a request: give one of the two`.

## Syntax highlighting and completions: `--install-editor <editor>`

```sh
api --install-editor sublime
```

Installs highlighting for `.api` files in an editor: `sublime`, `vscode`,
`cursor`, `rider`, `vim`, `nvim` or `nano`, in any case. The grammars are part of the
client, so what is installed is the one for the syntax this client reads.
Nothing is sent and no connection is needed.

Every editor gets a format command too, and every one but nano completions:
nano has no plugins that could ask for them. In Sublime Text,
VS Code, Cursor, Vim and Neovim what is installed asks the client what can
stand where the cursor is
([`api --complete`](#completing-a-file-for-an-editor---complete-file)) and
how the file is laid out ([`api --format`](#laying-a-file-out---format-file)).
A JetBrains IDE asks the client as a language server.

**The client that is asked is the one that installed**, by the path it was
run as, which the install writes beside what it installs. So an editor does
not ask an older `api` that happens to be on the `PATH` and lacks what is
asked for, and an editor that was not started from a shell needs no `PATH`.
A setting of the editor names another client, and where the installing
client is gone (a build that was cleaned away) it is the `api` on the
`PATH`. Run the install with the client the editor should use, and again
after that client has moved.

- **Each path written is a line on stdout.** What is left to do, if anything,
  is said on stderr.
- `sublime` writes `API.sublime-syntax`, `api_completions.py` (a plugin),
  `API.sublime-commands` and `api_client.json` (the installing client) to
  `Packages/User` of Sublime Text's data folder.
  Where Sublime Text has no folder it is an error, and none is made. The
  format command is `API: Format` in the command palette (`api_format` for a
  key binding). The setting `api_binary` names another client.
- `vim` and `nvim` write a package (`syntax/`, `ftdetect/`, `ftplugin/`, and
  `plugin/api.vim`, which names the installing client) to
  `~/.vim/pack/commerceos/start/api` and
  `~/.local/share/nvim/site/pack/commerceos/start/api`. Completion is omni
  completion, `ctrl+x ctrl+o`. `:ApiFormat` lays the file out (`:ApiFormat!`
  with a line for each member), and `gq` does the same to the lines it is
  given. `g:api_binary` names another client.
- `vscode` and `cursor` write `~/.local/share/api/editors/commerceos-api.vsix`
  and install it with the editor's own command (`code --install-extension`,
  `cursor --install-extension`). Without that command on the `PATH` the file
  is still written, the exit code is 1 and stderr says how to install it by
  hand. *Format Document* lays the file out. The setting
  `commerceosApi.binary` names another client than the one that packed the
  extension.
- `rider` writes two folders under `~/.local/share/api/editors`, for any
  JetBrains IDE, and says on stderr the step each needs in the IDE, once:
  - `commerceos-api`, a TextMate bundle, for the highlighting: add it under
    *Settings → Editor → TextMate Bundles*.
  - `commerceos-api-lsp`, the client as a language server
    ([`api --lsp`](#a-language-server-for-an-editor---lsp)), for completions
    and *Reformat Code*. It is read by the plugin LSP4IJ, from the
    Marketplace: *Settings → Languages & Frameworks → Language Servers*,
    `+`, and under *Template* choose *Import from custom template...* and
    that folder. The server is the client by the path it was run as, so run
    `--install-editor rider` again when the client has moved.
- `nano` writes `api.nanorc`, and `format.sh`, which hands nano's text to the
  client, to `~/.local/share/api/editors/nano`, **and adds one `include` line
  to your nanorc**, since nano reads no other syntax: to `~/.nanorc`, else
  `$XDG_CONFIG_HOME/nano/nanorc`, else `~/.config/nano/nanorc`, the first
  that is there, and to a new `~/.nanorc` where none is. The rest of that file
  stays as it is, and a line that is there is not added again. `ctrl+t
  ctrl+o` lays the file out, and `alt+3` comments a line in or out.
  - nano colours by regular expressions, mostly a line at a time, so an odd
    line is coloured wrong. It marks no errors.
  - nano has no themes, so the colours are the syntax's own: those of
    Monokai, for a dark background, in a terminal of 256 colours.
  - There is no formatting on Windows, nor where the home directory has a
    blank in its path: nano can't run such a formatter. stderr says the latter.
  - No setting names another client: run the install again with that one.
  - The `nano` that comes with macOS is pico, which highlights nothing. Where
    it is the one on the `PATH`, stderr says so.
- **A file that is there is replaced**, but for the nanorc. Running it again after an update of
  the client is how the highlighting is updated.
- An editor that is not one of the seven is `error: unknown editor …` with exit
  1. A file to run, a request or a `--describe` beside it is an error too:
  `--install-editor vim installs files and GET /people is a request: give one
  of the two`.

The grammars and what each covers are in `editors/`.

## Tab completion in a shell: `--shell-completions <shell>`

```sh
api --inst<tab>        # api --install-editor
```

`api --shell-completions <shell>` prints the script that completes the
client's command line in `zsh`, `bash` or `fish`. Nothing is sent and no
connection is needed. An install with Homebrew has put the scripts where the
shells look for them. Without it the shell has to load what is printed:

| Shell | |
|---|---|
| zsh | `source <(api --shell-completions zsh)` in `~/.zshrc`, behind its `compinit` |
| bash | `eval "$(api --shell-completions bash)"` in `~/.bashrc` (the bash 3.2 of macOS too) |
| fish | `api --shell-completions fish > ~/.config/fish/completions/api.fish` |

| Where | What tab offers |
|---|---|
| A word that starts with `-` | the options of `--help`; zsh and fish show what each is |
| Behind `--install-editor`, `--shell-completions` | the words the option takes |
| Behind `--describe`, `--asserts`, `--imports`, `--complete`, `--format` | `.api` files and directories |
| Behind `-m` | `.json` files, and what can be run, since `-m` may have no file |
| The first word that is no option | the methods, `.api` files and directories |

- **A URI, a body and the name of a connection are not completed.** Tab
  starts no client, so it sends nothing and opens no keychain. The
  interactive prompt completes URIs.
- The script is written from the options this client has. One that is kept in
  a file is of the client that wrote it: print it again after an update.
- A value is completed as a word of its own (`--format se`). Behind a `=`
  (`--format=se`) only some shells do.
- A request, a file to run or a document beside it is an error:
  `--shell-completions zsh prints a script and GET /people is a request: give
  one of the two`.

## 7. Directives: `sleep`, `sleep while`, `assert`, `confirm`, `exit`, `set`, `url`

Besides requests and includes, a few control lines are recognised. `sleep while`
and `assert` send a request whose answer is only judged, never printed as data.
`confirm` pauses and asks for user confirmation before continuing, and `exit`
ends the run.

### `sleep N`

Pause before the next step. `N` is seconds by default; `s`, `ms`, and fractions
work (`sleep 2`, `sleep 500ms`, `sleep 1.5s`).

### `sleep [N] while [not] <request>`

Wait for something asynchronous on the server by polling a request every `N`
seconds (default 5) until its answer flips, then carry on with the next line.
The first check happens immediately.

```
POST /imports { "source": "erp" }

# Wait until the import queue is empty…
sleep 20 while GET /imports~where(state=running)~count

# …or until the data has arrived.
sleep while not GET /people~count

GET /people~take(5) > /tmp/people.json
```

- `while X` loops **while X is truthy**; `while not X` loops **while X is falsy**.
  Truthiness is the same as for `&&`/`||` chains: `false`, `null`, `0`, `""` and
  non-2xx statuses like 404 are falsy; everything else on a 2xx is truthy.
- The request is any single-line request (implied `GET` included, bodies allowed).
  It can't be a `&&`/`||` chain and can't write to an outfile.
- Polls print nothing. In silent batch mode the loop logs one line when it starts and one
  when it ends (`↳ waited 1m40s (5 checks)`), so a long pause is explained.
- There is no maximum wait; ctrl+c stops the run.
- A 401/403, 5xx, 408/429, or timeout during a poll aborts the whole run with
  exit 1, exactly as in a chain. Retrying an unanswerable question forever would
  hide a broken token or server.

### `assert [not] <request>`

Run a request once and stop the batch unless the answer is truthy (`not`: unless
it's falsy). Put it at the top as a pre-check that the environment holds what
the batch depends on, or after a write to verify the result.

```
assert GET /companies/com.heads.seedID=ourcompany
assert not GET /people~where(givenName=Test)~count

PUT /people [ … ]
```

- Truthiness is the chain rule again, so `assert GET /companies/…` fails on a
  404 and `assert not GET /…~count` fails once the count is non-zero.
- The request follows the `sleep while` rules: one line, implied `GET` allowed,
  no `&&`/`||`, no `> outfile`. Its body is read as a plain line's is:
  comments are stripped and a raw tab in a string is escaped.
- The status line is printed like any request's; the body never is, so an
  assert can't pollute a batch's stdout.
- A status the line was prepared for prints orange instead of red: the 404
  that lets `assert not` pass, and a 404 on any chain segment that has another
  after it (`GET /x || PUT /x {…}`). Red is kept for a "no" nobody asked for
  and for 401/403/408/429/5xx, which are never an answer.
- Failure exits 1 before anything else runs, naming the reason — the status
  (`assertion failed: assert GET /companies/x (404 Not Found)`) or the falsy
  body (`(0)`, `(null)`). A 401/403, 5xx, or timeout also exits 1.

### `confirm [message]`

Pause and ask for user confirmation before continuing. Useful for manual approval
gates in longer batch runs. If a message is provided, it becomes the prompt; if
not, the default is "Continue?". The prompt defaults to `? [Y/n]` unless the
message already ends with `?`.

```
PUT /release { "version": "1.0.0" }

confirm Ready to deploy to production?

POST /deploy { "go": true }
```

- Everything after `confirm` on the line is the message, a `&&` or `||`
  included: `confirm Seed a && b?` asks exactly that, and is not a chain.
- Enter, `y`, or `yes` continues; anything else prints `aborted` and stops the
  batch with exit 0 (the user declined, so it's not a failure).
- In silent batch mode the confirm line is echoed, then the prompt appears on stderr.
- The answer is read from the terminal. With no terminal (CI, cron, an agent's
  shell) it is read from stdin, so it can be piped: `yes | api -s file.api`
  answers every `confirm` with yes, `echo n | api -s file.api` declines the
  first.
- **A question nobody answered is not a yes.** End of input (no terminal and
  stdin empty or closed, or ctrl+D at a terminal) stops the batch with
  `aborted (could not read confirmation)` and **exit 1**: nothing after the
  `confirm` is sent. An empty line is Enter and still accepts.
- When the program itself is on stdin (`api -`, `cat file.api | api -`)
  there is nothing left there to answer with, so without a terminal a `confirm`
  in it always stops the run.

### `exit`

End the run there, with exit code 0. Nothing after it is sent.

```
GET /about/env/==dev && (
  dev.api
  exit
)
GET /about/env/==production && (
  prod.api
  exit
)
PUT /neither { "env": "unknown" }
```

- **A line of its own**, at the top level or in a [group](#groups---), or
  **the last segment of a chain**: `GET /about/env/==production && exit`,
  `GET /people/com.mi6.id=007 || exit`. In a chain it runs by the chain
  rule, as a request there would.
- **It ends the whole run**, also from an included or an imported file: not
  that file alone.
- **It is no failure.** The exit code is 0, under `-f` too, and a silent
  batch logs the line `exit` where the run ended. An `exit` that a chain
  did not reach is not in the `↳ skipped` note.
- **It takes nothing.** `exit 1`, and an `exit` with a segment behind it
  (`exit && GET /x`), stop the batch before anything is sent: `` `exit`
  takes no value, and stands alone on its line or last in a chain``. A
  ` # comment` may stand behind it. To end a run as a failure, use an
  `assert`.
- It is not a condition: `assert exit` and `sleep while exit` are errors.
- The `-p` preview lists it and does not count it as a request.
- **At the prompt, `exit` typed alone ends the session.** In a pasted block
  or a file run from the prompt it ends that program, and the session stays
  open, as after a failed `assert`.
- A file called `exit` is included by a path: `./exit`.

### `set <object>`

Change settings for the requests that follow in this file, as their options
on the command line do for a whole run. The settings are a JSON object, and a
setting is named as its long option is: `--include-nulls` is
`"include-nulls"`.

```
GET /about > /tmp/about.json                 # as the server answers

set {
  "export": "com.heads.seedID",
  "include-nulls": true
}

GET /users > /tmp/users.json                 # seed data, nulls included
shared/checks.api                            # another file: neither
GET /companies > /tmp/companies.json         # seed data, nulls included

set { "export": null }

GET /people~count > /tmp/count.json          # as the server answers, nulls included
```

| Member | Value | Is | Does to the requests under it |
|---|---|---|---|
| `"export"` | an external id, `"com.heads.seedID"` | `--export <external-id>` | [responses are rewritten as seed data](#exporting-seed-data---export-external-id) |
| `"include-nulls"` | `true` | `-i` | members that are `null` are in the response |
| `"fail-fast"` | `true` | `-f` | [the first response of 400 or above ends the run](#stopping-at-the-first-failure--f---fail-fast) |
| `"ndjson"` | `true` | `--ndjson` | NDJSON is sent and asked for |
| `"raw"` | `true` | `-r` | JSON is printed and written to a `> file` as it came, not indented |
| `"stream"` | `true` | `--stream` | [a response bound for a `> file` is written as it arrives](#streaming-large-exports---stream) |
| `"timeout"` | whole seconds, `30` | `--timeout <seconds>` | a request is given up on when nothing has arrived for that long; `0` is no timeout |

- **It is written like a body.** The object starts on the `set` line and may
  go on below it until its brackets close, and it may hold `//`, `#` and
  `/* */` comments. A ` # comment` may stand behind its last line.
- **A setting the object does not name is left as it is.** The object is a
  change, not everything that is set: `set { "export": null }` above turns
  export off and leaves nulls on. One line may change one setting or all
  seven.
- **`null` or `false` turns a setting off**, and for `timeout` is the
  default of ten minutes again.
- **`set @settings.json` reads the object from a file**, exactly as an
  `import` line reads its JSON: one file, no glob, no `~map(…)` and no `~string`, relative
  to the **working directory** (`~/` expands), and with the same comments
  allowed in it. In an imported file the `@file` is a file of that import,
  looked for next to the file and then from the top of the import.
- It holds **from the line down, to the line that turns it off or the end
  of the file**. A later line for the same setting replaces the earlier one
  from there on.
- It is **the file's own**. A file it includes, and a file of an import, runs
  with nothing set, and the setting is back when the including file carries
  on. An included or imported file may have `set` lines of its own, which end
  with that file and never reach the file that included it. That holds for
  `"fail-fast"` too: a failed request in an included file is passed as it
  is without the line.
- **An option on the command line holds for the whole run**, included files
  too, and no line turns it off or gives it another value. The batch log
  says so under a line that asked for something else, once for each setting
  of the line that was kept from what it says: `↳ ignored: -i is set`,
  `↳ ignored: --export com.heads.seedID is set`. A line can only turn a
  setting on that the command line left alone. `--no-stream` is the one
  option that keeps a setting off: under it `"stream": true` is ignored.
- **Only these seven are settings.** What decides where a request goes and
  as whom (`-b`, `-k`, `--token`, `-c`, `--no-keychain`, `--me`) is never a
  file's to set, and neither is what is for the reader of a run (`-s`, `-p`,
  `-d`, `-m`). A name that is no setting, a value a setting does not take, an
  object with nothing in it, JSON that can't be read or an export name that
  is no namespaced key stops the batch with exit 1 before anything is sent:
  `unknown setting `nulls` (one of export, include-nulls, fail-fast, ndjson,
  raw, stream, timeout)`. One member that can't be used refuses the whole
  line. So a file that needs a setting does not run without it on a client
  that lacks it.
- **The line in words is no longer read.** 3.4.0 wrote a setting as `set
  include-nulls` and `set export off`. Such a line stops the batch, with what
  to write in its place: ``a `set` line takes a JSON object: write `set {
  "include-nulls": true }` ``.
- A `set` line is a line of its own. In a `&&`/`||` chain, and in a
  [group](#groups---), it stops the batch before anything is sent.
- The `-p` preview and the batch log list the line where it is written, the
  object on one line as a body is shown (`set
  {"export":"com.heads.seedID","include-nulls":true}`) and an `@file` by its
  name. It is not counted as a request.
- **At the prompt** a `set` line changes what the session has set. Tab
  behind `set ` writes the opening of the object with the first setting
  (`set {"export": `) and goes through the seven; behind `set {"in` it
  completes the name. Behind the `:` of a switch it writes `true` and goes
  on to `false`, and behind a `,` it goes through the settings the line
  does not name yet. Shift+Tab goes back, and from the first to the line
  as it was typed. [`ctrl+t` opens the same settings as a
  menu](#the-settings-menu-ctrlt). The session stands where the command line stands for a
  batch: what it has set holds for every line typed after it and for a file
  run from the prompt, and a `set` line in that file does not turn it off
  (the log says `↳ ignored: the session has set {"include-nulls":true}`).
  Unlike the command line, the session's settings can be changed: the last
  `set` line wins, also over an option the session was started with (`api
  -i`, then `set {"include-nulls": false}`).
- As a one-shot argument on its own (`api 'set {"include-nulls": true}'`) it
  would send nothing and is an error; give the option. In an argument of
  several lines it is a line like any other.

### The same syntax at the prompt and on the command line

Every line in this section, a chain, and an include can also be typed at the
interactive prompt or passed as one-shot arguments. The three entry points read
the same grammar with one parser, so a line means the same request wherever it
is written: body comments are stripped and raw newlines inside strings escaped
everywhere, an absolute `.api` path is an include everywhere, and a chain
segment that isn't a request is an error everywhere. `tests/parity.rs` runs one
table of lines through all three and compares what reached the server.

**Interactive prompt.** The line is read as `.api` syntax. One request is sent
as typed (a body-less `PUT` opens the body editor, which is the prompt's own;
ctrl+d there sends the body, and a body that is not closed is refused as on the
line: nothing is sent and the editor stays open. A `> file` on the line is
kept, and written when the body is sent);
anything else runs in the session: `confirm` asks in the hint line (`y`/enter or
`n`/esc), `sleep` and `sleep while` show a spinner and stop on esc, `assert`
logs the line as typed (`assert GET /x`) with its status but not the body and
leaves `↳ assertion failed (null)` under the status line when it fails, `url`
checks the current
connection, and `seed.api` runs the file with each request logged as if typed.
A pasted block of several lines runs line by line, as a file would; pasting a
request line, a directive or a block replaces whatever is on the line, so a
paste over the starting `GET /` is just the paste. In an input of several
lines (a new line is `ctrl+n`, `alt+enter` or `shift+enter`) it replaces the
line the cursor is on and no other, so a request pasted on a new, empty line
is a second request, sent after the first.
**The URL of an API request, pasted at the URI of a request, is its path**:
`https://abc.app.heads.com/api/v1/people~take(5)` over `GET /` is `GET
/people~take(5)`. It takes the place of the URI that is there, and the method,
the body and the outfile stay; a pasted `GET https://…/api/v1/people` is `GET
/people`. A URL under another prefix than the session's keeps it
(`/api/v2/people`). The request goes to the server the session is connected
to, and the hint line says so when the URL names another: `pasted from
abc.app.heads.com, sends to localhost:5000`. A URL in a body, in quotes, in
the parentheses of an operator or behind a `=` is pasted as it is, and so is
one that is not under `/api`. Only a paste is read so: a URL that is typed, or
stands in a file, is not. Tab on a
line that is a path (`se`, `shared/`, `~/seeds/`) completes it to a directory
or a `.api` file; a path starting with `/` completes as a URI. A block or a
file carries on past a plain line that is answered with an error status, and
past one whose outfile could not be written (`Error writing to …`), as a
batch does; a chain stops there, and so does the program under `-f`. A stopped program (failed assert, declined confirm, a request
that got no answer, esc) leaves the session open, with the settings it had
before a file that stopped set some of its own.

**One-shot arguments.** The positional arguments are joined into one line. A
directive, an include, a `&&`/`||` chain, or several lines in one quoted
argument run through the batch runner exactly like a file, so
`api assert /companies/x` exits 1 on failure and `api seed.api` runs the
file. Quote the `&&` or the whole line so the shell doesn't take it. A plain
`METHOD URI [BODY]` is sent directly, after the same reading: a `> file` may sit
in any argument (`api GET /people ">" out.json`, `api GET /people "> out.json"`,
`api "GET /people > out.json"` are the same), and a body may carry comments or
raw newlines just as in a file. One plain request is that single request
however it is quoted: `api -s "GET /people"` prints what `api -s GET /people`
prints (the body alone, not a batch log), and `echo '{…}' | api "PUT /x"`
sends the piped body.

In both places a mistyped request reports `not a request or .api file`, where
it used to be sent as a GET to a nonsense path or silently re-send the previous
request.

### `url has <text>` / `url is <url>`

Environment gate. Before anything runs, the configured base URL must match at
least one `url` line in the file (or its includes). No match aborts the whole
batch, so test data can't be sent to the wrong environment. Multiple `url`
lines form an allowlist.

```
url has localhost:5000
url has test.app.heads.com
url is https://cos.example.com
```

- A `url` line is a line of its own. In a `&&`/`||` chain (`url has x && PUT
  /y {…}`) it stops the batch before anything is sent, as every directive in
  a chain does, and so it does in a [group](#groups---): the gate is checked
  before the first request, and can't wait for an answer.
- `url has <text>` is a substring match against the base URL as the client
  has it (`http://localhost:5000`: scheme in lower case, no trailing `/`, no
  `/api/v1`). The text is compared as written, so `url has localhost:5000/`
  matches nothing.
- `url is <url>` is the whole base URL, and its value is read as a base URL
  is read from `-b`: `url is https://cos.example.com/`, `url is
  HTTPS://COS.example.com/api/v1` and `url is cos.example.com` all name
  `https://cos.example.com`. A host is the same in any case; a path below it
  (`https://host/tenant`) is compared as written.

## 8. Running

```sh
api parent.api                        # from a file
cat parent.api | api -                # from stdin
api -s parent.api                     # silent batch mode (see below)
api -sp parent.api                    # preview the requests, confirm before sending
api -sf parent.api                    # stop at the first failed request (see below)
api -sm parent.api                    # ask for what a failed `PUT /assert` lacks (see below)
api -t abc -s parent.api              # against a tenant, https://abc.app.heads.com (see below)
api -s --offline-imports parent.api   # fetch no import: run what the import cache holds
api --export com.heads.seedID GET /users > users.json   # a response as seed data (see below)
echo '{"name":"Ann"}' | api PUT /people/com.mi6.id=008  # a body from stdin
```

A single request reads a piped stdin as its body only when it is a `POST`,
`PUT` or `PATCH` and no body argument was given. Any other request leaves
stdin alone, so it never waits for a pipe and can sit inside a `while read`
loop.

**A piped body is sent as it is.** Only the blanks around it are trimmed.
One that starts with `@` is that text, not the name of a file to send.
It is not read the way a body argument or a body in a `.api` file is: `//`,
`#` and `/* */` comments are not stripped, and a raw newline in a string is
not escaped. A piped body is often not JSON at all (CSV, NDJSON), and a
` #` in it is data. JSON with comments goes in a body argument, in a `.api`
file, or through something that strips them before the pipe.

**A file is run by naming it**, and `-` is the file on stdin. The name needs
no `.api` at its end (`api seeds.txt`), and a file that is not there is
`include not found: sed.api`. `api` with no arguments opens the prompt, so a
file on stdin is asked for with the `-`.

A file and a request are two different runs. Both on one command line
(`api -s seed.api GET /people`, `api - GET /people`) is an error, before
anything is sent: `seed.api runs a file and GET /people is a request: give
one of the two`.

`-a <file>` (`--all`) is how a file was run up to 3.4.4 and is still read,
with `-a -` or a bare `-a` for stdin: `api -sa seed.api` is `api -s
seed.api`. It is not in `--help`.

`--describe`, `--asserts`, `--imports`, `--complete` and `--format` each print
a document about a file and send nothing. A file to run or a request beside one of them is an error
too: `--imports a.api prints a document and GET /people is a request: give
one of the two`.

An option given twice (`-k a -k b`) is an error (`--key was given twice`), and
so is one with no value behind it (`--export needs a value`).

### Previewing (`-p`, `--preview`)

`-p` lists what would be sent (imports and includes followed) and asks
`Run? [Y/n]` once, before the first request. It asks before sending; it is
**not a dry run**: Enter, `y` or `yes` sends everything.

- `n` prints `aborted`, sends nothing and exits 0.
- The header counts the requests of the program and lists their methods:
  `Preview — 3 requests | GET PUT [http://localhost:5000]`. The request of an
  `assert` and of a `sleep while` is one of them; a `sleep`, a `confirm`, an
  `exit` and a `set` line are listed and not counted. The lines of a
  [group](#groups---) are listed under its `&& (`, indented, and their
  requests are counted, whether or not the run would reach them.
- The answer is read like a `confirm`'s: from the terminal, or from stdin when
  there is none. A question nobody answered (end of input) sends nothing,
  prints `aborted (could not read confirmation)` and exits 1.
- To print the resolved program without sending anything from a shell with no
  terminal: `echo n | api -sp file.api`. To run it unattended:
  `yes | api -sp file.api`, or leave `-p` off.

### Stopping at the first failure (`-f`, `--fail-fast`)

Without `-f` a batch carries on past a request that fails: a 404, a 409 or a
500 on a plain request line prints its status and the next line runs, and the
exit code is 0. With `-f` the first response of **400 or above** ends the run,
and so does a redirect that was not followed (below):

```sh
api -sf seed.api
```

```
[http://localhost:5000]
PUT /people/com.mi6.id=007 {"name":"James Bond"}
└─HTTP/1.1 200 OK 0.02s
PUT /assert {"api/v1/people~count":{"is":3}}
└─HTTP/1.1 409 Conflict 0.01s
{
  "@type": "failed assertion",
  "error": "One or more assertions failed.",
  "details": "1 of 1 assertion failed.",
  "failures": {
    "api/v1/people~count": {
      "was": 2,
      "expected": {
        "is": 3
      }
    }
  }
}
```

- Nothing after the failing request is sent, and the exit code is 1.
- A file can ask for it itself with a [`set { "fail-fast": true }` line](#set-object),
  for the requests under the line in that file.
- **The failing response's body is the last thing on stdout**, exactly as the
  server sent it, in silent batch mode too (where bodies are otherwise not printed). A
  tool driving the client reads the reason from there; the status line stays
  where it always is (stdout in silent batch mode, stderr otherwise).
- The server pretty-prints its JSON, so the body is usually several lines. In
  `-sf` output it is everything after the last `└─HTTP/1.1 …` line. For a
  single request (`api -f PUT /assert @asserts.json`) the status line goes to
  stderr and stdout is the body alone, which is the easiest thing to parse.
- This is how to check conditions with the `/assert` endpoint. `PUT /assert`
  takes a body that maps API paths, written from the base (`api/v1/…`), to
  what they should hold (`is`, `is not`, and `is in` / `is not in` with an
  array of alternatives), any number of them in one request:

  ```
  PUT /assert {
    "api/v1/people~count": { "is": 3 },
    "api/v1/people/com.mi6.id=007/givenName": { "is": "James" },
    "api/v1/people/com.mi6.id=006/personalNumber": { "is not": null }
  }
  ```

  Every assertion holding answers `200` with `null` and the batch goes on. A
  failed one answers `409` `failed assertion`, with an entry per failed path
  under `failures` (`was`, `expected`, a `suggestion` where there is one,
  and the `type` of the path, with `members` for the members of an object
  that is asserted); a request the server can't read answers `400`. `-f` turns both into
  a stopped batch with that body on stdout.
- **What an assertion may hold**, beside `is` and `is not`:

  ```
  PUT /assert {
    "api/v1/stores/com.x.id=1/chain": {
      "is in": ["7-eleven", "pressbyran"],          // one of these
      "description": "Every store belongs to a chain."
    },
    "api/v1/stores/com.x.id=1/status": { "is not in": [null, "Pending"] },
    "api/v1/people/com.x.id=1/givenName": {
      "is": { "@resolveValue": "$prior/familyName" } // what a selector answers
    },
    "api/v1/config-panels/com.x.p/configuration/chain": {
      "is in": { "@resolveValue": "api/v1/key-value-stores/com.x.s/cfg/chains" },
      "suggest": { "@resolveValue": "api/v1/key-value-stores/com.x.s/cfg/chains" }
    }
  }
  ```

  - `is in` and `is not in` take an array of alternatives, each compared as
    `is` compares: any of them, or none of them.
  - `suggest` (a value or a list) and `resolveSuggest` (a selector or a
    list) say what to write where the assertion fails; `same as` and `not
    same as` take one selector each; `description` is handed back in the
    failure, as written.
  - `default` (one value, or a directive) is the value the path gets where
    nobody says another: a suggestion is offered in the form of `-m`, and
    [a default is written without asking](#setting-what-an-assertion-fails-on--m---param-file).
    It stands beside `is not` or `is not in`, which fail on a path that
    holds nothing. A server that does not know the key passes it over.
  - **Where a value stands, a directive may stand**: in `is`, `is not`, `is
    in`, `is not in` and `suggest`, as the whole value, as one alternative
    of a list, or as a member at any depth. `{ "@resolveValue":
    "<selector>" }` is what the selector answers (`$prior` is the object the
    path stands in, `$this` what it holds), `{ "@value": 5 }` is that value,
    and a false `"@if": "<selector>"` beside either leaves out what it
    stands on. The server reads them: a failure shows the values they
    answered under `expected` and as suggestions, never the directive.
  - Any other key that begins with `@` (a typo such as `@resolvevalue`, or
    a directive on the assertion itself, beside `is`) answers `400`, and so
    does a selector that addresses nothing.
- **A condition on a value is written with those directives**, on the
  value's own path, so that `-m` can still ask for the value and write it.
  A selector that starts at `$this` reads from the value, with the
  operators a URI takes (`length/<3`, `<1`, `!~@`, `~~<pattern>`):

  ```
  PUT /assert {
    // Three characters or more.
    "api/v1/stores/com.x.id=1/name": {
      "is not in": [null, { "@resolveValue": "$this", "@if": "$this/length/<3" }],
      "description": "Three characters or more"
    },
    // Matches ^[A-Z][A-Z]-[0-9]+$.
    "api/v1/stores/com.x.id=1/code": {
      "is": { "@resolveValue": "$this/!!%5E[A-Z][A-Z]-[0-9]%2B%24" },
      "is not": null
    }
  }
  ```

  - **`"is not in": [null, { "@resolveValue": "$this", "@if": "<condition>"
    }]`** fails where the condition is true: the alternative is then the
    value itself, which the value must not be. Where it is false the
    alternative is left out. So the condition is the one that makes the
    value **wrong**: `$this/length/<3` for a text of three characters or
    more, `$this/<1` for a number of 1 or more. A condition that is right
    can't be turned round with `/==false`: such an assertion holds for
    every value.
  - **`"is": { "@resolveValue": "$this/!!<pattern>" }` beside `"is not":
    null`** holds for a text that matches the regular expression: `!!` is
    the text where it matches and `null` where it does not. A `null` and an
    empty text match nothing.
  - **Write a `+` of a pattern as `%2B`**, and `^` and `$` as `%5E` and
    `%24` to be safe. A `+` as it is makes the selector address nothing
    (`400`). A quantifier in braces (`{2}`) is not read, written either
    way: write what it stands for (`[A-Z][A-Z]`).
  - **Give such an assertion a `description`.** It is all the form of `-m`
    has to say of it: the failure itself holds the value (`"is not in":
    [null, "ab"]`) or, for a pattern, `"is": null`, and the form does not
    put either in words.
- **Put `PUT /assert` on a line of its own.** A pass is `200` with `null`,
  and `null` is falsy to `&&`/`||`, to `sleep while` and to the `assert`
  keyword. So `PUT /assert {…} && PUT /x {…}` never runs the write, and
  `assert PUT /assert {…}` fails when the assertions hold.
- The `assert` keyword still works and still reports its own failures, with
  or without `-f`. A failed assertion is a verdict and prints no body.
- An `assert` or a `sleep while` poll that gets a status that is never an
  answer (401/403/408/429/5xx) says so on stderr (`… could not be evaluated,
  aborting`) and, under `-f`, the body of that response is the last thing on
  stdout, as for any other response that ends the run.
- **A question may still be answered "no".** A chain segment with another
  after it (`GET /x || PUT /x {…}`), `assert not`, and a `sleep while` poll
  ask something, and a 404 or 409 is their answer, so they don't trip `-f`.
  The last request of a chain is a plain request and does. A status that is
  never an answer (401/403/408/429/5xx) ends the run from anywhere.
- An error is not written to a `> outfile`: under `-f` the file is left
  alone and the body goes to stdout.
- **A write is not sent on by a `301`, a `302` or a `303`.** Followed, such a
  redirect turns a `POST`, `PUT`, `PATCH` or `DELETE` into a `GET` without
  its body, and the `200` of that `GET` would stand under the write. The
  redirect is the answer: its status is printed, a chain reads it as a "no",
  and `-f` stops at it. A `GET` and a `HEAD` are sent on, and a `307` or a
  `308` sends any request on as it is.
- It works for one request too: `api -f PUT /assert '{…}'` exits 1 on a 4xx
  or 5xx where it otherwise exits 0. At the interactive prompt, `api -f` makes a
  pasted block or a `seed.api` run stop at the failing request and says
  `stopped at 409 (--fail-fast)`; the session stays open.

### Setting what an assertion fails on (`-m`, `--param [FILE]`)

Parameter mode answers a failed `PUT /assert` instead of only reporting it:
the paths it fails on are given values, each is written with a `PUT`, and the
assertion is sent again, until it holds.

```sh
api -sm seed.api                      # ask for the values at the terminal
api -sm params.json seed.api          # write the file's values, ask for the rest
api -sf --param params.json seed.api  # in CI: the file's values, then -f decides
api -m params.json PUT /assert @asserts.json
api -sf seed.api -m '{ "api/v1/people/com.heads.foo=123/name": "Johnny" }'
api -sm params.json -m tooling.json seed.api   # tooling.json is only read
```

- **It is for a `PUT /assert` that answers `409 failed assertion`**: on a
  line of its own, in a chain, or as one request. The `assert` keyword and
  any other `409` are as they are without `-m`.
- **A parameters file is one JSON object of path: value**, written like a
  body (comments allowed) and read like every `@file`, relative to the
  working directory:

  ```json
  {
    "api/v1/people/com.heads.foo=123/name": "Johnny"
  }
  ```

  - **Parameters have one format, wherever they are written**: in the
    file, on the command line and pasted into the form. One object, or a
    list of objects (`[{ … }, { … }]`), **with only keys that begin with
    `api/`**: the path as an assertion writes it, from the base, whatever
    its version (`api/v1/…`, `api/me/v1/…`).
  - Any other key stops the run before anything is sent, a short spelling
    of a path too (`/people/…`, `/api/v1/…`, `v1/…`): `error: parameters
    file params.json: "/people/x/name" is not a path from api/`.
  - Of two objects of a list that name a path, the later one counts.

  A value is written only to a path an
  assertion fails on, once, without asking. A path that holds is never
  written to, and a `null` is no value: it would clear what is there. A
  member of an object that is asserted is named by its own path
  (`…/com.heads.foo=123/name`), or the file gives the object for the path.
  A value may be a directive (`{ "@resolveValue": "api/v1/…" }`): it is
  written as it is, and the server reads it where it is written.
- **Parameters may be written on the command line**, in the place of the
  file or beside it: a word behind `-m` that starts with `{`, or with the
  `[{` of a list of objects, is the parameters themselves.

  ```sh
  api -sf seed.api -m '{ "api/v1/people/com.heads.foo=123/name": "Johnny" }'
  api -sf -m params.json -m '{ "api/v1/config/webshop/siteURL": "https://x" }' seed.api
  ```

  - It is read as a body argument is (comments allowed, a raw newline in a
    string escaped), and its values are a file's values: each is written
    only to a path an assertion fails on, once, without asking, in front of
    a `default`, and a secret among them is the mask in the log.
  - **`-m` may be given several times**, with any number of objects and
    of files (below).
  - **What the command line says comes before every file** for the same
    path, wherever they stand, and of two objects the later one counts.
    A `null` there is no value, and leaves the file's.
  - **It is never saved to a parameters file**: it was said for this
    run. What is typed in the form is still saved to the first file, where
    one is named. With no file nothing is saved, and `--save-secrets` is an
    error.
  - An object that can't be read stops the run before anything is sent:
    `error: the parameters of -m: …`.
  - A value on the command line is in the history of the shell and in the
    list of processes. Give a secret in the file, or type it in the form.
- **`-m` takes several parameters files, each behind a `-m` of its own. What is typed is saved to the first,
  and the others are only read.** They are for values that come from
  somewhere else, a tool that runs the client or a set of values that
  several environments share, beside the file a person fills in:

  ```sh
  api -sm params.json -m tooling.json -m shared.json seed.api
  ```

  - **A path gets the value of the first file that has one**, in the order
    the files are given: `params.json`, then `tooling.json`, then
    `shared.json`. A file behind the first is a backup: it says something
    only of the paths no file in front of it has a value for. A `null` is
    no value, so the next file's is taken. (In one file that is a list of
    objects it is the later object that counts, as ever.)
  - **A value of any of them is a file's value**: written only to a path
    an assertion fails on, once, without asking, in front of a `default`,
    and a secret among them is the mask in the log.
  - **Only the first file is written to.** A value that is typed in the
    form is saved there, also where it was typed over the value of another
    file, and it counts from then on. A value that is found wrong is taken
    out of the first file alone: another file keeps the value it has for
    the path, and the next run writes that one.
  - `--save-secrets` saves to the first file as well.
  - **Every file is read before anything is sent.** One that is not there,
    is no object of path: value, or has a key that is no path from `api/`
    stops the run, whichever place it has.
  - The line that says what was saved names the first file (`> params.json
    (2 values)`). Nothing is said of the others.
- **What no file has a value for gets the `default` of its assertion**,
  where the failed assertion answers one and the path held nothing. It is
  written as a value of the file is: once, without asking, with a terminal
  or without one.

  ```
  PUT /assert {
    "api/v1/config/root-order/customerReturnSerial/nextOrdinal": { "is not in": [null, 0], "default": 1000000 },
    "api/v1/config/webshop/siteURL": { "is not": null, "default": { "@resolveValue": "api/v1/config/api/publicBaseURL" } }
  }
  ```

  - **The default is the author's to say, and the server's to answer.** An
    assertion carries `default` beside `is not` or `is not in`: one value,
    or a directive. The server resolves it where the assertion fails and
    answers it in the failure, as `"default": 1000000`, and the client
    writes what it answered. A server that does not know the key answers no
    default, and the path is asked for like any other.
  - **A default is never written over a value.** It is written where the
    failure says the path held nothing: its `was` is `null`, a number that
    is zero, `""`, `[]` or `{}`. `false` is a value, since somebody may
    have set it, and so are `"0"` and a text of blanks. A failure that does
    not say what the path held (no `was`) gets no default written.
  - **A default that is not written for that reason is a path without
    one**: it is asked for in the form, or the `409` stands where there is
    no terminal, and stderr says why its default was not used, under `-s`
    too: `warning: the default of api/v1/orders/com.x.id=1/status was not
    written: the path holds a value`. In the form such a default is not
    filled in, since enter alone would write it over the value: `tab`
    offers it, first where the assertion suggests nothing itself and else
    behind its suggestions.
  - **A value of the file comes first**, and is all that is written to its
    path: where it is refused, or leaves the assertion failing, the default
    is not written behind it. It is written whatever the path held: the
    tenant said it.
  - **A default that is refused, or that leaves its assertion failing, is a
    path without one**: it is asked for in the form, or the `409` stands
    where there is no terminal. One that was refused is filled in, in front
    of a `suggestion`: the path still holds nothing. One that was written
    and left the assertion failing is what the path holds by then, and is
    offered like any default over a value.
  - **What is no value is not written**, and not filled in: a default the
    server left out (it resolved to nothing), a `null`, the mask, a
    directive the server sent back as written, one the assertion itself
    rules out (`0` beside `"is not in": [null, 0]`), and one of a path
    that was not compared or that no value can be put at.
  - **The default of a secret is written as any default is**: a key that
    was generated. It is the mask in the log of its write, and dots where
    the form fills it in.
  - **A default that holds is saved to the parameters file**, the first
    one, where `-m` names a file: it was written, and the assertion, sent
    again, no longer fails on its path. So a value that was generated is
    generated once: the next run writes the same one as a value of the
    file, here and against another environment.
    - It is saved as the value the server answered, not as the directive
      that made it, by its path, as a value that is typed is saved.
    - **With a terminal or without one**: a run in CI that writes a default
      writes it to the file too. The line that says so is on stderr (`>
      params.json (2 values)`), under the status of the assertion that
      holds.
    - A default that was refused, or that left its assertion failing, is
      not saved.
    - **A secret is saved under `--save-secrets` only**, as a secret that
      is typed: without it the line counts it (`1 secret not saved, see
      --save-secrets`), and the default is not written again where the
      path holds it.
    - From then on it is a value of the file: it is written wherever the
      assertion fails on its path, whatever the path held, and a `default`
      that is changed in the `.api` file does not reach an environment
      whose file has the path. Take the member out of the file to have the
      default again.
  - **The log says which write it was**, in a note under its status:

    ```
    PUT api/v1/config/root-order/outgoingTradeOrderSerial/nextOrdinal 500000
    └─HTTP/1.1 200 OK 0.01s
    PUT api/v1/config/root-order/customerReturnSerial/nextOrdinal 1000000
    └─HTTP/1.1 200 OK 0.01s
    ↳ default
    ```

  - **A default that reads what another path of the same request gets** is
    not there the first time: the server leaves out a default that
    resolves to nothing, and its path is asked for. Assert the path it
    reads in a `PUT /assert` of its own, above.
  - Without `-m` nothing is written: the `409` stands, and its failure
    shows the default.
- **What neither has a value for is asked for at the terminal**, in a
  form that is drawn on stderr and reads its keys from the terminal,
  whatever stdin is:

  ```
  ─── Add the missing values ────────────────────────────────────
  api/v1/people/com.heads.foo=123
    └──name:           "Jahnny"
    └──personalNumber:

  The name of the agent
  was "Johnny", needs to be "Jahnny"

  ↑/↓ to move, tab for suggestions, enter to confirm, esc to skip
  ```

  - **While it is asked for, only the form is there**: under a blank line
    that sets it off from the log, a rule as wide as
    the terminal with `Add the missing values` in it, and under it a tree
    of the records and their fields, one line a field with its name and its
    value. The path of a record is said once, over its fields. The request
    of the assertion and its `409` are not in the log: the request is
    logged when the form is gone, with the answer that stands (below).
  - **The cursor stands in the field that is typed in**, whose name is
    bold; the other fields are faded. It starts on the first field, also where a suggestion has filled
    it in: it is there to be confirmed.
  - **Under the tree stands what there is to say of that one field**, and
    it changes as the cursor moves: what the field is, then what it was and
    what it needs to be (`was "Johnny", needs to be "Jahnny"`), and what
    the last write to it was answered. What it was is left out where it is
    what it must not be: `must not be null`, not `was null, must not be
    null`. It is
    drawn as the text is, and each value in it in the colours of the JSON
    it is: a string, a number, `true`/`false`/`null`, and the keys and
    brackets of an object, as a body is coloured under `-x`.
  - **What a field is comes from the failed assertion, or else from the
    API.** A `description` in a failure's entry of the `409` is what is
    shown (for an object, an object of descriptions by member). Where the
    assertion says nothing, it is the description `GET <path>~metadata`
    answers. A field neither says anything of has no such line.
  - **What type a value is comes from the failed assertion too**: the
    `type` of its entry, and for an object that is asserted the `type` of
    each member under `members`. It says how what is typed is read (a
    text, a list, one of a few values) and whether it is a secret. A
    failure without it, of a server from before a failure said the type,
    leaves that to `GET <path>~metadata` as well. A field whose failure
    says its type and has a `description` costs no request.
  - **A description is shown as plain text, on one line.** The API writes
    its descriptions in Markdown: a link is its text (`[GDPR](https://…)`
    is `GDPR`), and the marks of emphasis and of code are left out. What
    does not fit on the line is cut.
  - **A path that is to hold an object asks for its members.** For `"is":
    { "name": "Johnny", "gdprForgotten": true }` each member that is not as
    expected is a field of its own, and they are written as one `PUT` of the
    object to the path. A member that is as expected already is not asked
    for.
  - **The server's `suggestion` is filled in** (for a failed `is`, that is
    the value of `is`), and `tab` / `shift+tab` go through its `suggestions`
    where there are several.
  - **`tab` goes through what a value can be**, as it goes through the
    values of an enum at the prompt: after the server's suggestions, the
    alternatives of an `"is in": [ … ]`, and, where the assertion does not
    say what the value is to be, the values its type takes: `true` and
    `false` for a boolean, the literals of an enum. What an `is not` or an
    `is not in` rules out is not offered. The first of what the assertion
    offers is filled in, to be confirmed or gone on from with `tab`; of the
    values of a type none is, where there are several. The line under the tree says
    them: `needs to be "Ann", "Bob" or "Cy"`, `must not be null, can be
    true or false`. Anything else can still be typed.
  - **A directive in the assertion is read by the server**, so the form
    has what it answered: for `"is in": { "@resolveValue": "<a list>" }`
    `tab` goes through the elements of that list, the value of `"is": {
    "@resolveValue": … }` is filled in, and a `suggest` that resolves to a
    list is a suggestion an element. A failure that still holds a directive
    comes from a server that does not read them in an assertion: its path
    is listed with `this server did not read the `@resolveValue` of the
    assertion`, and is not asked for or written to.
  - **A text is taken as it is typed, and stands in quotes.** Where the
    value's type is a string, or an enum of strings, `42` is the text
    `"42"`. The quotes are drawn around what is typed, in the colour of a
    string: they are not typed and can't be left out, since the type says
    what the value is. A field that is empty and not typed in has none, and
    an empty field is still not written. Any other value is JSON where what
    is typed is JSON (`42`, `true`, `{"a": 1}`), in the colours of that
    JSON, and text otherwise. `ctrl+u` empties the field. A text with a
    line break written out in it (`\n`) is asked about (below).
  - **A list is typed as the JSON array it is** (`["kiosk", "24h"]`), also
    a list of texts: a field whose type is a list (`string[]`) is no text,
    and has no quotes drawn around it. What is no list there is not sent,
    and neither is, in any field that is no text, what opens as a list or
    an object does and can't be read (`["kiosk"`): the field says so in red
    (`not sent: the value is a list, written as ["a", "b"]`), as a value
    that is wrong, and the form does not end on it.
  - **A field is edited as a line of an editor is.** `←`/`→` walk the
    cursor through what is there, a value that was filled in too, and what
    is typed or pasted goes in where it stands. `home`/`end` (`ctrl+a`,
    `ctrl+e`) go to its ends, `alt+←`/`alt+→` (or `ctrl`) go by the word,
    `backspace` and `delete` take out a character, `ctrl+w` the word in
    front, `ctrl+k` what is behind the cursor and `ctrl+u` all of it. Of a
    value too long for its line the part the cursor is in is shown.
  - **A value of several lines is pasted with its lines**: a private key, a
    certificate, as its `.pem` file has it. The field stays one line, and a
    line break in it is one character, drawn as a dim `↵` (a dot in a
    secret): the cursor steps over it and `backspace` takes it out. What is
    said of the field says how many lines it holds (`must not be null  28
    lines`), of a secret too.
    - **Until a key is pressed in the field, its first lines stand in rows
      under its name**, to be looked at before enter writes them:

      ```
      └──certificate:
      │  -----BEGIN CERTIFICATE-----
      │  MIIEyjCCArKgAwIBAgIIG8/maByOzV4wDQYJKoZIhvcNAQELBQAwcTELMAkGA1UE
      │  BhMCU0UxEjAQBgNVBAgTCVN0b2NraG9s  … 26 more lines
      └──installPath:
      ```

      That is right after the paste, and whenever the cursor comes to a
      field that holds such a value, from another field. Enter confirms
      it as ever. Any other key makes the field one line again and does
      what it does there. A secret is dots, a row a line. The terminal's
      cursor is not drawn while the rows are there, and on a terminal too
      short for them the field is one line throughout.
    - **The line ends and blanks behind the last line of a paste are
      dropped**: they can't be seen, and whether a selection took them is
      chance. A paste into an empty field loses the blanks in front too.
    - In a field that holds a list, and where a list or an object is typed
      into a field of no type, a pasted line end is no part of the value
      and is dropped: JSON that was laid out over lines is pasted as it is.
    - What is written and saved is JSON, so a line break is `\n` there:
      `PUT <path> "-----BEGIN…\nMIIJ…"`, and one line in the parameters
      file.
  - **A text with a line break written out in it is asked about, and is
    not written before it is said what it is.** A key is often copied as
    one line with `\n` written out, as a JSON file or an environment
    variable has it, and `C:\new` is written the same way and means
    something else. So it is asked, in a line of its own under the field:

    ```
    api/v1/config/oauth2
      └──privateKeyPem: •••••••••••••••••••••••••••••••••••••••••••••
      └──── treat inline \n as line breaks? yes no
      └──certificate:

    The key the integration signs with, a PEM block
    must not be null

    ←/→ to choose, enter to confirm, esc to go back
    ```

    - **It is asked of a text that has `\n` or `\r\n` in it**, a backslash
      and the letters, wherever they stand: in `C:\Users\name` too. The
      line names what it found: `\r\n` where every one of them is written
      so, and else `\n`. A backslash that is written out itself is a
      backslash: `a\\nb` has no line break in it and is not asked about.
    - **Yes makes each of them a line break**, one for a `\n` and one for
      a `\r\n`. The field then holds the text with its lines, a `↵` where
      each was.
    - **No leaves the text as it is typed.** It is not asked about again
      until it is changed.
    - **Nothing else of the text is read, whatever is said.** Its quotes
      stay (`"Ann"` is a name with quotes in it), and so does any other
      backslash: `\t` is a backslash and a `t`. What is typed is the text,
      and it is written as the JSON string of it.
    - **It is for a field that holds a text**: a secret, a string, and a
      field of no type where what is typed is no JSON. There a text in its
      quotes is the JSON string it is, as ever, and nothing is asked.
    - **A paste puts the cursor on the question at once.** Typed key by
      key, the line is there as soon as a `\n` is, and the cursor stays in
      the field: enter goes to the question and writes nothing.
    - **At the question `←`/`→` move between yes and no, and enter takes
      the one the cursor is on**, which is the one that is marked: the
      terminal's own cursor is not drawn there. `y` and `n` say it at
      once. What is said is written and asserted as enter does a field.
      Esc goes back to the field with nothing said, and any other key goes
      back to it too and does what it does there.
    - **The cursor starts on the answer that is likely.** On yes for a
      text with a `\r\n` in it, which nothing else is written as, for one
      with `-----BEGIN` in it, and for one with three `\n` or more. On no
      for any other: one or two `\n` alone may be a path (`C:\new`). It is
      where the cursor starts and no more: nothing is said before enter,
      `y` or `n`.
    - **At the question the text is shown as the answer makes it**, in
      three rows under the name of its field, and it changes as the cursor
      moves between the answers:

      ```
      └──certificate:                          └──certificate:
      │  -----BEGIN CERTIFICATE-----            │  -----BEGIN CERTIFICATE-----\r\nMIIEyjCCArKg…
      │  MIIEyjCCArKgAwIBAgIIG8/maByOzV4w       │
      │  BhMCU0UxEjAQ  … 26 more lines          │
      └──── treat inline \r\n … yes no         └──── treat inline \r\n … yes no
      ```

      - **Under yes a row is a line**, the first three, and the third says
        how many more there are. A line too long for its row is cut (`…`).
      - **Under no it is the text as it is typed**, folded over the three
        rows and cut where they end.
      - **It is three rows under both**, so what is asked stands where it
        stood.
      - **Of a secret every character is a dot but the `\n` and `\r\n`
        that are written out**: what shows is where its lines break, and
        not what it holds.
      - On a terminal too short for it the three rows are the first to go,
        and the field is drawn as it is elsewhere. While the cursor is in
        the field, the value stands behind its name as ever.
    - **Nothing writes a text it is still to be said of**: an arrow leaves
      its field as it is, with a red block behind it, and on the last field
      the form does not end: the cursor goes to the question of the first
      such field. The question is drawn under the field the cursor is on.
    - **A value that was given is not asked about**: a suggestion or a
      default that is filled in, and the value that pasted parameters or a
      parameters file have for the field. They are JSON and say what they
      mean: `\n` there is a line break, and `\\n` a backslash and an `n`.
    - **To type a line break, type `\n`** and say yes. Enter confirms, as
      ever.
  - **An array or an object is on one line**, a blank behind each comma
    and colon (`["Ann", "Bob"]`), in the colours of the JSON it is. One
    that is suggested and confirmed is written as the value it is, also
    where the type is a string.
  - **Enter confirms a field: its value is written, and the assertion of
    its path is sent alone.** Where that holds the cursor goes on to the
    next field. A field left empty is passed, and is not written.
  - **An arrow confirms what was typed in the field it leaves**, as enter
    does, and moves on whatever comes of it: a value that is wrong is red
    where it stands. That is a value that was typed, pasted or picked with
    `tab`. One that was filled in and not touched is passed as it is.
  - **A value that is not as asserted is shown at once**: the cursor stays
    in its field, and what is said of the field under the tree flashes
    twice, as a notice of the prompt pulses. That is what the field is and
    what it needs to be. Nothing is added to it, and the keys stay where
    they are:

    ```
    api/v1/stores/com.x.id=1
      └──code: "se-1"

    The code the store has in the ERP
    was "se-1", needs to match ^[A-Z][A-Z]-[0-9]+$

    ↑/↓ to move, tab for suggestions, enter to confirm, esc to skip
    ```

    A write the server refuses adds why, in red, while the field holds that
    value (`refused: 400 Bad Request: failed coercion: …`). A field nothing
    is said of says `not valid`. The value is on the server by then: the
    path held a value that was not as asserted before it, too. Type another
    value, or empty the field (`ctrl+u`) to pass it.
  - **A value that was found wrong is red** once the cursor is on another
    field, for as long as the field holds it.
  - **A field that was passed with nothing in it has a red block** where
    its value is still to be typed, once the cursor is on another field
    (after enter or an arrow), until it has a value.
  - **On the last field the form ends**, when every field that has a value
    holds: one that was filled in and passed with the arrows is confirmed
    then, and the
    first that is wrong gets the cursor. The assertion is then sent again,
    whole, and what is still not as asserted is asked for again.
  - **The members of an object are not asserted alone.** They are written
    as one `PUT` of the object when the form ends.
  - **The form and its assertion are one thing in the log.** What the form
    sends is not logged: the write of a value, taken or refused, the
    assertion of one path, the `~metadata` of a field. A value that is
    typed five times is five writes, and none of them is in the log. What
    is logged is the `PUT /assert` itself, once, with the answer that
    stands when the form is gone.
  - **Parameters that are pasted are not typed into a field**: each field
    takes the value they have for it. That is for the run that ends up in
    the form with values that were thought to be set: paste the whole of
    the parameters, the file as it is, and the form picks what it asks for.

    ```
    { "api/v1/config-panels/com.x.p/configuration": { "storeName": "Kiosk 7", "contact": { "name": "Ann" } },
      "api/v1/config-panels/com.x.p/configuration/storeCode": "SE-1" }
    ```

    - **What is pasted is parameters by its keys**: an object, or a list
      of objects, whose keys begin with `api/`. Comments may stand where a
      parameters file has them, above its object, in it and under it, so a
      file is pasted as it is. Anything else is the text
      it is, for the field the cursor is on: an object with other keys is
      the value of a field.
    - **A field takes the value of its own path**, or its part of an
      object that is given for a path above it (`…/configuration` for
      `…/configuration/contact/name`). The key that names the most of the
      path counts, and of two that name as much the later one. A `null` is
      no value, and what no field is asked for is passed over.
    - **It takes the place of what the field held**, a suggestion that was
      filled in too.
    - **Each value is written and asserted at once**, as enter does it, and
      is saved to the parameters file as a value that was typed is. One
      that is not as asserted, or is refused, is red where it stands. The
      members of an object are written as one `PUT` when the form ends.
    - **The cursor goes to the first field that is still empty or wrong.**
      Where there is none the form ends as it does on its last field:
      every field that was filled in and not confirmed is confirmed then.
    - **What came of it is said in the place of the keys**, until the next
      key: `9 values taken; 3 are not asked for here`, `nothing of what was
      pasted is asked for here`.
    - **Parameters that can't be used are refused whole**, in red, and
      nothing of them is taken or typed: JSON that can't be read (`not
      taken: trailing comma at line 4 column 1`), and a key among them that
      is no path from `api/` (`not taken: "people/x" is not a path from
      api/`).
    - A secret that is pasted is dots in its field, as one that is typed.
  - **Esc leaves it**: the `409` stands, as without `-m` (the batch goes on,
    or stops under `-f` with the body on stdout). What was confirmed before
    is written, and stays. `ctrl+c` ends the run.
  - **What an assertion works out from the value itself is not put in
    words.** For an expectation with a directive that reads `$this` (`"is
    not in": [null, { "@resolveValue": "$this", "@if": "$this/length/<3"
    }]`) the server answers with the value in it (`"is not in": [null,
    "ae"]`), which is no rule to read. The form says nothing of such an
    expectation: what is asked for is the `description`'s to say, and it is
    the description that flashes for a value that fails. Any other
    expectation of the same assertion is said as ever.
  - **A value that is to match a pattern says so**: `was "se-1", needs to
    match ^[A-Z][A-Z]-[0-9]+$`, for an assertion whose `is` is `{
    "@resolveValue": "$this/!!<pattern>" }`. The pattern is read from the
    assertion as it was sent, decoded, since the failure only has the `null`
    the selector answered. It is drawn in the colours of its parts: an
    anchor (`^`, `$`), a class (`[A-Z]`), a quantifier (`+`, `{2,3}`), an
    escape (`\d`, `.`), what groups (`(`, `|`, `)`), and the text it
    matches as it stands.
  - A path no value can be put at is one line, with the reason, and is not
    asked for: one behind an operator (`…~count`) or in a selector (`a ??
    b`), and one the server did not compare (its `message` is shown).
- **A `PUT /assert` is logged once, with the answer that stands.** Under
  `-m` its request line is held back until that is known: the `200` of the
  assertion that holds, also where it failed first and was sent again, or
  the `409` where nothing more was set (the form was left with esc, or
  there is no terminal and the file has no value for it). A `409` it got on
  the way is not in the log. One that stands is printed in orange, as an
  answer that was asked for; a `400`, or any other status, is red as ever.
- **A secret is not shown.** A value the server masks (`********`), or
  whose type is a secret, has what is there, what is expected of it and
  what is typed drawn as the mask or as dots. The mask has no colour of a
  value; a `null` has the colour it has for every field. The mask itself
  is never filled in or suggested.
  - **A secret in an object or a list that is typed is dots where it
    stands** (`{"user": "u1", "password": "•••••••"}`), at any depth, and
    the mask in what is said of the field. It is so while the value is
    being typed, before it is whole. What such a value holds is the API's
    to say: for a field whose type may hold other values `GET
    <path>~metadata` is asked when the form opens, and at a member that
    holds records of their own when that member is opened. A member the
    API does not know is shown as it is typed.
- **A secret that is written from the parameters file is the mask in the
  log of its write** (`PUT <path> "********"`), also where the path holds
  nothing yet. The server gets the value as it is.
  - **Whether a value is a secret is its type's to say**, and the failed
    assertion says the type of each path it fails on (`"type":
    "secret?"`). The members of an object that is asserted are masked each
    by its own type: `PUT <path> {"name":"Ann","password":"********"}`.
  - **A failure that says no type is asked about**: `GET <path>~metadata`,
    once for each value of the file that is written, before the write.
    That is a server from before a failure said the type. The request is
    not in the log.
  - **A value that holds other values is masked part by part**, at any
    depth: a member of an object, an entry of a map, and the same in every
    element of a list (`[{"user":"u1","password":"********"}]`). A list of
    secrets is the mask whole. A `null` is as it is: it is what clears a
    member.
  - **What such a value holds is the API's to say.** A failure says the
    type of its path and one level of `members`, so for an object or a
    list the file gives (`"is not": null` on a configuration, and the
    configuration in the file; a member that is an object itself)
    `~metadata` is asked, before the write. Where that stops, at a member
    that holds records of their own (the credentials of a user), it is
    asked at that member's path too, once for a list.
  - **A path the API has no answer for is logged as it is**, and so is a
    member the API does not know. So is a value whose type is not a
    secret: a key in a member that is typed `string` is in the log. Keep the log of such a run as you keep the
    parameters file.
- **A value of the parameters file is logged as the request it is**, in
  front of the assertion it was written for. That is what a run without a
  terminal leaves to read. What is typed in the form is not logged (above).

  ```
  PUT api/v1/people/com.heads.foo=123/name "Johnny"
  └─HTTP/1.1 200 OK 0.01s
  PUT /assert {"api/v1/people/com.heads.foo=123/name":{"is":"Johnny"}}
  └─HTTP/1.1 200 OK 0.01s
  ```

- **A write that is refused does not end the run**, under `-f` neither. The
  form says why under the tree (`refused: 400 Bad Request: failed coercion:
  …`), for a value that was typed as for a value of the parameters file,
  whose status is in the log too. A value of the file that was
  written and is asked for says `written, and it is still not as
  asserted`: the server does not say beforehand that no write changes a
  value.
- **What is typed is saved to the parameters file**, so the next run does
  not ask for it, and the file a form filled in is the file for CI:

  ```
  > params.json (2 values; 1 secret not saved, see --save-secrets)
  ```

  - **A value is saved when it holds**: it was written, and the assertion
    of its path held when it was sent alone. It is in the file there and
    then, while the form is still open, whatever becomes of the form or of
    the run (esc, `ctrl+c`, a closed terminal). A value that was refused,
    or that is not as asserted, is not saved. A member of an object is
    saved once the write of its object is taken, when the form has ended.
  - **A value that is found wrong takes its path out of the file.** The
    file may have a value for it, from an earlier run or from a moment ago
    in the same form: typing `1`, which holds, and then `0`, which does
    not, leaves the file with no value for the path, and the next run asks
    for it. The member is removed whole, and what stands around it stays.
  - What was saved and removed is said in one line, when the form is gone
    (`> params.json (2 values; 1 value removed)`).
  - It is saved by the path of the value itself, as the assertion writes
    it (`api/v1/people/com.heads.foo=123/name`), as a new member, last in
    the object. A path the file names already gets the value where it
    stands. In a file that is a list of objects that is in every object
    that names the path, and a new member is the last object's.
  - **The file keeps what it holds**: its other members, its comments and
    its layout. It is replaced in one step, and keeps its mode.
  - **A file with nothing in it has no values yet**, as `{}` has none, and
    so has one that is all comments: `touch params.json` starts one. A
    file that is not there is still an error, since a mistyped name would
    start a new file.
  - **A secret is not saved**: it is asked for on every run. `--save-secrets`
    saves it too, in plain text, and is an error without a parameters file.
    Keep such a file out of the repository.
  - **Neither is an object or a list that holds a secret**: it is not saved
    in part, and counts as one secret that was not saved.
  - What is saved is the value that was typed or confirmed. A suggestion
    that came from a `@resolveValue` is saved as the value it answered
    that day, and is what later runs write.
  - The line is on stderr, under `-s` too: a file of yours was written to.
    A file that can't be written to is a warning, and the run goes on.
  - `-m` alone saves nowhere. Without a terminal nothing is typed: a run
    in CI writes to the file only a default that it wrote and that holds.
- **Without a terminal nothing is asked.** The file's values and the
  defaults are written, the assertion is sent once more, and what it answers
  then is the answer. `-m` without a file writes the defaults there, and
  nothing where there are none.
- **`-m` may stand in front of what is run.** A word behind it is the
  parameters file only when it is named `.json`, and the parameters
  themselves when it starts with `{` or `[{`: `api -sm seed.api` runs
  `seed.api`.
  `-m @<file>` and `--param=<file>` are a file whatever its name. Among
  other short options it stands anywhere: `-smf`, `-sfm` and `-msf` are the
  same.
- It needs a file to run or a request: `api -m` alone is an error. The
  interactive prompt has no parameter mode yet.
- It is not a `set` setting: like `-p`, it is for the reader of a run.

### Exporting seed data (`--export <external-id>`)

A response read from one environment can't be written to another as it is. Every
record carries its database key (`identifiers.key`), and a write that names a
record by a key no record has is refused (`400 failed indexing`). `--export`
rewrites each response so that it can be sent back with `PUT`, to the environment
it was read from or to a different one, any number of times, and find or create
the same records:

```sh
api --export com.heads.seedID GET /users > users.json
api -c staging PUT /users @users.json
```

```
# what the server answers                          # what --export prints
{                                                  {
  "name": "Ann",                                     "@type": "person",
  "@type": "person",                                 "identifiers": {
  "identifiers": {                                     "key?": "98850c77…",
    "key": "98850c77…"                                 "com.heads.seedID": "98850c77…"
  },                                                 },
  "employer": {                                      "name": "Ann",
    "identifiers": {                                 "employer": {
      "key": "27b65eb8…",                              "identifiers": {
      "com.heads.seedID": "ourcompany"                   "com.heads.seedID": "ourcompany"
    }                                                  }
  },                                                 }
  "password": "********"                           }
}
```

What it does to every object in the response, however deep:

- **`identifiers.key` is removed.** No `key` is left in an export.
- **A record that has another identifier** (`com.heads.seedID`, a `userId`,
  anything besides `@type`) is found by that one, where it was read and
  anywhere else. It gets nothing in the key's place.
- **A record with no other identifier keeps its key twice**: under the name
  you gave (`com.heads.seedID` above) and as `key?`, the key that may name
  nothing. Where a record has that key, `key?` names it, so the first write
  back to the environment it was read from finds the record and gives it the
  name. Where none has, the API reads the identifiers as if `key?` were not
  there: the first write creates the record with the name, and the next one
  finds it by the name. `key?` is written only here, beside the name made
  from the key.
- **An identifier that is `null` is not one the record has.** With `-i` the
  server lists identifiers a record doesn't have (`"clientID": null`); such a
  record still has only its key and keeps it as `key?` and under the name.
  The `null` member stays in the output, since `-i` asked for it.
- **Neither is an identifier that is masked.** A value the server sent as
  `********` is left out (below), and a record can't be found by it: a
  record whose only other identifier is masked keeps its key as `key?` and
  under the name, like one that has none.
- **A member whose value is masked (`********`, or the seven `*******` some
  members are masked with) is left out**, and a warning
  on stderr says where: `warning: response had masked data, left out at
  oauth2Clients/secret, localCredentials/password and 1 other place`. A path
  is written from the top of the response and leaves out positions in lists,
  so it is one place however many records had it. Two places are named and
  the rest are counted.
  - It is not written as `null`: a `null` in a `PUT` body clears the member,
    so an export sent back where it was read would empty every secret it
    touched. A member that is not written is kept on a record that exists
    and not set on one that is created. With `-i` it is left out too.
  - A list that holds a masked value is left out whole. A response that is
    nothing but a masked value, or a list of them, is `null`.
  - The warning is printed under `-s` too. The run goes on and the exit code
    does not change: `-f` is for what the server refused.
  - **A batch says it once more where it ends**, so the warning is not lost
    in a long log: `warning: 2 responses had masked data left out of the
    export; read those members out with ~just or ~without`. Also when the
    batch is stopped (`-f`, a failed `assert`). One request says it once.
  - A secret in an export is a sign that the read asked for too much. Read
    the members that are wanted (`~just(…)`), or leave the masked ones out
    (`~without(…)`), and set a secret some other way.
- **`identifiers` moves to the front of its object**, behind `@type`. Other
  members keep the order the server gave them.

Rules:

- The name is a **namespaced key**, the form the API wants an external
  identifier's name in: exactly three dot-separated segments of letters,
  digits and `_`, at most 128 characters (`com.heads.seedID`). The second
  segment may also hold `-`, the third `-` and `$`. Anything else is an error
  before a request is sent, which is also what catches a forgotten name
  (`api --export GET /users`).
- **The server has to know `key?`** to take an export that holds one. A
  server that doesn't refuses the write with `400 failed coercion` (`The key
  'key?' is not a valid namespaced key`). An export in which every record had
  another identifier holds no `key?` and is not affected.
- It applies to **2xx JSON responses**, wherever they go: stdout, a `> file`,
  `>> file`, the clipboard. An error body is left as the server sent it, so
  `-f` output is unaffected, and request bodies are never touched.
- It works for one request and in a batch (`api --export com.heads.seedID
  -s export.api`, with a `> file` per request). For only some requests of
  a file, write a [`set { "export": … }` line](#set-object) in it.
- **At the interactive prompt, export mode is a row of the [settings
  menu](#the-settings-menu-ctrlt)** that `ctrl+t` opens, and `export` shows
  at the right of the hint line while it is on. `set { "export": "<name>" }`
  typed at the prompt does the same. The masked-data warning shows in the hint line,
  and in a file, a pasted block or a chain also as a `↳` note under the
  request it is about, since the next request has the hint line at once.
- Output is indented; `-r` prints it on one line. NDJSON (`--ndjson`, or a
  `> file.ndjson`) is rewritten line by line.
- A response that is not JSON (a `> file.csv`, a `.sql`, plain text) is written unchanged,
  with `WARNING: --export left a response that is not JSON unchanged`.
- `&&`/`||`, `assert` and `sleep while` judge what the server answered, not
  the rewritten body.
- The whole body is needed, so `--stream` is ignored while export is on (at
  the prompt, `export` takes the place of the `streaming` marker).

### The settings menu (`ctrl+t`)

At the interactive prompt `ctrl+t` opens a menu of the settings a
[`set` line](#set-object) can change, in the place of the command area,
the way `ctrl+h` opens the shortcuts:

```
› Response streaming                    off
  Export mode (responses as seed data)  com.heads.seedID
  Include nulls                         on
  Fail fast                             off
  NDJSON                                off
  Raw JSON (no pretty printing)         off
  Timeout                               600s

  ↑/↓ to move, enter to change, ctrl+t or esc to close
```

- `↑`/`↓` move the cursor, round from the last row to the first. `enter` or
  the space bar changes the row it is on. The menu opens on its first row
  every time, so the same keys always reach the same setting.
- **It stays open** until `ctrl+t` or `esc`, so several settings can be
  changed in one visit. Any other key closes it and does what it does at the
  prompt.
- **A row is a `set` line.** Changing one is typing `set {"include-nulls":
  true}` or `set {"fail-fast": false}`: it changes what the session has set,
  for every request
  sent from then on and for a file run from the prompt. A setting typed with
  `set`, or given when the session was started (`api -i`), shows in the menu
  as it stands.
- **A value that has to be typed is asked for** in the command area, as
  `ctrl+s` asks for a connection's name: the seconds of the timeout, and the
  name for export mode the first time it is turned on. An answer that can't
  be used (a name that is not a namespaced key, a timeout that is no whole
  number) is refused with a notice and stays on the line to correct; `esc`
  or an empty answer leaves the setting as it was. The menu is back when the
  dialog ends. The export name is remembered until the session ends, so
  turning export on again doesn't ask; a session started with `--export
  <name>` has it already, and `set { "export": "<other-name>" }` changes it.
- What was changed is said in the menu's last row, in the place of the hint,
  as the hint line of the prompt says it: `include-nulls on`, `export on:
  com.heads.seedID`, `timeout 45s`. On a server that does not stream, the
  first row says `streaming not available on this server` and stays off. In
  a session started with `--no-stream` it says `streaming is off: the
  session was started with --no-stream`, and so does a typed `set
  {"stream": true}`.
- **A small terminal gets a smaller menu, not a broken one.** On a narrow
  one a label is cut and the value stays: a row always ends in what the
  setting is at. On one too short for every row the blank rows go first,
  then the settings are shown as many as there is room for, moved along
  with the cursor. The row the cursor is on and the last row are always
  there. A value too long for its column (an export name of 128
  characters) is cut in front, and the labels stay.
- **What is on is marked at the right of the hint line**, one word each:
  `nulls · fail-fast · ndjson · raw · timeout 45s`, and last `export` or
  `streaming`. On a line too narrow for all of them the ones on the left go
  first.
- There is no key for one setting alone: `ctrl+r` no longer turns export
  mode on and off, and `ctrl+t` opens the menu where it turned streaming on
  and off. Streaming is the menu's first row: `ctrl+t`, `enter`.

### Credentials from disk (`--no-keychain`)

By default the client stores connections in the OS keychain, which needs an
unlocked desktop session — no good for an agent, a container, or CI. Passing
`--no-keychain` moves all credential I/O to a plaintext JSON file instead.

```sh
api --no-keychain -s seed.api
```

The flag is what activates file mode. `API_CREDENTIALS_FILE` alone does
nothing — without `--no-keychain` the client still reads the keychain and
ignores the variable entirely.

**Where the file lives**, in order:

1. `API_CREDENTIALS_FILE`, if set — an absolute path is safest. Set to
   nothing (`API_CREDENTIALS_FILE=`) it is not set.
2. Otherwise `./.api-credentials.json`, relative to the **current working
   directory**. Running from a different directory silently finds no
   credentials, so prefer the env var in scripts.

**File format.** `default` names the connection used when no `-c` is given:

```json
{
  "connections": [
    {
      "name": "local",
      "url": "http://localhost:5000",
      "auth_type": "key",
      "credential": "<api key>",
      "client_id": ""
    }
  ],
  "default": "local"
}
```

- `auth_type` is `"key"` (Basic), `"token"` (Bearer), or `"oauth2"`, read in
  any case (`"Token"`). A key that has the shape of a JWT (it starts with
  `ey` and is longer than 180 characters) is a token whatever it was saved
  as, or given with `-k`, and is sent as Bearer. A connection with any other `auth_type` is not used:
  its credential is not sent as a kind it was not saved as.
- For `"oauth2"`, put the client secret in `credential` and the client ID in
  `client_id`; the client exchanges them for a token at startup, and again
  when a request is answered `401` because the token ran out. That request is
  then sent once more, unchanged, in a batch as at the prompt.
- For `"key"` and `"token"`, `client_id` is `""` or left out.
- A `url` without a scheme gets one inferred: `http` for `localhost`, an IP
  address, or anything with an explicit port; `https` otherwise. A scheme is
  read in any case, and a trailing `/`, `/api` or `/api/v1` (in any case
  too) is dropped, here and for `-b`: the base URL is the host, not the API
  path. A scheme other than `http` and `https` (`ftp://host`), or one that
  is not written whole (`http:/host`), is refused: `-b` with exit 1, a saved
  connection by not being used.
- A UTF-8 byte order mark in front of the file is ignored.

**Using it.** With a `default` set, no connection flags are needed at all:

```sh
export API_CREDENTIALS_FILE=/run/secrets/api-credentials.json
api --no-keychain -s seed.api                 # uses the default connection
api --no-keychain -c staging GET /people       # pick another by alias
api --no-keychain -k "$API_KEY" GET /people    # URL from file, key from the CLI
```

`-c` takes a connection's alias, or its URL (with or without the scheme) when
exactly one saved connection has that URL. A URL that several connections
share is an error that lists them, exit 1 with nothing sent: which credential
to send is not guessed. An alias always wins over a URL.

```
Connection "cos.example.com" fits several saved connections: staging, staging-admin. Name one of them.
```

A `-k`/`--token` on the command line overrides the stored credential but keeps
the file's URL, so one file can serve several keys, for the default
connection and for one chosen with `-c`. `-b` beside `-c` overrides the URL
and keeps that connection's stored credential. What the command line gives
always wins.

**`-t <name>` (`--tenant`) is a tenant's host**: `-t abc` is the base URL
`https://abc.app.heads.com`.

```sh
api -t abc GET /people                 # the saved connection for abc.app.heads.com
api -t abc -k "$API_KEY" GET /people   # the tenant's host, a key from the CLI
api -c staging -t abc GET /people      # staging's credential, the tenant's host
```

- **It takes the credential of the one saved connection for that host**, as
  `-c abc.app.heads.com` does: a connection whose URL is
  `https://abc.app.heads.com`, saved under any alias. `-k` or `--token`
  beside it wins over the stored credential.
- **Where no connection is saved for the host it is `-b` with that URL**:
  no saved credential is sent, the default connection's neither. Give one
  with `-k` or `--token`, or lend one with `-c`.
- Several saved connections for the host is an error that lists them, exit
  1 with nothing sent: `Tenant "abc" fits several saved connections: abc,
  abc-admin. Name one of them with -c.`
- A name is one word of letters, digits and `-`, read in any case. A host
  with its domain, a URL or a path is refused (`a tenant is one name … Give
  a URL with -b`), and so is the name of a method: `api -t GET /people` was
  how streaming was turned on, and is not sent to a host called `get`.
- `-t` beside `-b` or `--1p` is an error: each of them names the host.
- A file's `url` lines see the base URL a tenant stands for: `url has
  abc.app.heads.com` passes under `-t abc`.

`-b` without `-c` uses no saved connection at all: the default connection's
credential was saved for another host and is not sent to this one. Give the
credential too (`-b … -k …`), or name the connection that lends it (`-c`).

A `-b` that names no host (`-b ""` from a variable that is not set, `-b
http://`) is not a base URL. A request or a batch ends with `Error: no base URL
specified. Use -b <url> or -c <connection>.` and exit 1: it is not sent to the
default connection in its place. Only the interactive prompt opens as it does
without `-b`.

```sh
api --no-keychain -c staging -k "$OTHER_KEY" GET /people      # staging's URL, another key
api --no-keychain -c staging -b http://localhost:5000 GET /people   # staging's credential, another host
```

**No file at all** is also fine — pass both parts explicitly and nothing is read
or written:

```sh
api --no-keychain -b https://cos.example.com -k "$API_KEY" -s seed.api
```

**Failure modes to know.** A file that does not exist is an empty store, with
no warning: without `-b` you get

```
Error: no base URL specified. Use -b <url> or -c <connection>.
```

If you see that while expecting the file to work, check the path and that
`--no-keychain` was actually passed.

A `default` that names no connection in the file is said to be that, and no
saved connection is used:

```
WARNING: the default connection "locl" is not among the saved connections (local, stage). No saved connection is used.
```

The same is said when the file has no connections at all (`… is not among
the saved connections (none)`).

A connection that can't be used as it is written is named with the reason.
As the default it is a warning and no saved connection is used (the
interactive prompt then opens on the connection picker, as it does when
there is no default); asked for with `-c` it ends a request or a batch with
exit 1, and at a terminal the prompt says why and opens:

```
WARNING: the default connection "local" can't be used: its auth_type "bearer" is not "key", "token" or "oauth2". No saved connection is used.
The connection "local" can't be used: a base URL starts with http:// or https://, not ftp://.
```

A file that exists but can't be read, or is not valid (a trailing comma is
enough), is said to be so and is not used:

```
WARNING: could not read /run/secrets/api-credentials.json: it is not what the client wrote there (trailing comma at line 1 column 105). No saved connection is used.
```

Such a file is never written over. Saving a connection from the prompt
(`ctrl+s`) is refused with the same reason until the file is fixed or removed.

**Security.** The file is plaintext. A file the client creates can be read
by you alone (`0600`); one that was already there keeps the mode it has, so
check a file you made yourself. Keep real keys out of the repo:

```sh
chmod 600 "$API_CREDENTIALS_FILE"     # for a file you created yourself
echo '.api-credentials.json' >> .gitignore
```

A save replaces the file in one step. A file that is a symlink is written
where the link points. Where the file can't be replaced (it is mounted on its
own, as a container secret is, or its directory is not writable) it is
written as it stands.

Prefer a path outside the working tree (`/run/secrets/...`, `$XDG_RUNTIME_DIR`)
for anything but a local dev key. Saving a connection with `ctrl+s` in
interactive mode writes to this file too, so an interactive session can create
it for later non-interactive runs.

### Silent batch mode (`-s`)

Prints the env URL once, then each request line followed by a compact
`└─HTTP/1.1 <status> <time>` line. Response bodies are suppressed (but still
written to `> outfile` targets when present).

```
[http://localhost:5000]
PUT /people/com.mi6.id=007 {"name":"James Bond"}
└─HTTP/1.1 200 OK 0.02s
GET /people > out.json
└─HTTP/1.1 200 OK 0.04s
```

Use this when you only care that requests succeeded or want a tidy log of a
seeding run.

A request line is logged as it is written, the body on one line and a
`> outfile` last: `PUT /people [{"name":"Ann"}] > /tmp/put.json`. The `-p`
preview shows it the same way.

**At a terminal a logged request is one row**, as it is in the log of the
interactive prompt: the method, the URI and the outfile are whole, and the
body is cut to what is left of the row (`PUT /people [{"name":"Ann"},{"na… >
/tmp/put.json`). A body there is no room for is left out, and a URI wider
than the terminal wraps. What is sent is the whole body. **A log that is not
a terminal has every line whole** (a pipe, a file, CI), and so has the `-p`
preview: `api -s seed.api | cat` shows a body the terminal cut. The writes
of `-m` are logged the same way. An `@file` body of
an imported file is logged with the path its line has (`@data/body.json`),
not the path in the import cache it was read from.

A reader that stops reading does not stop the batch. With `api -s seed.api |
head -2` every request is still sent; what would have been printed after the
pipe closed is dropped, and the exit code is the one the requests earned.

A slow request shows a self-erasing progress line (`⠙ received 12.4 MB`) on
stderr, but only when stderr is a terminal. Captured or piped output never
contains it, so a log holds the same lines however long a request took.

## 9. A complete example

`workshop.api`:

```
# Seed test data and verify
PUT /people/com.mi6.id=007 { "name": "James Bond" }

PUT /people [
  {
    "identifiers": { "com.mi6.id": "006" },
    "name": "Alec Trevelyan",
    "bio": "Former 00 agent.
Defected to the Janus Syndicate."
  }
]

# Address from a glob of JSON snippets
PUT /people/com.mi6.id=006/addresses @addresses/006-*.json

# Bring in additional shared seeds
shared/agencies.api
shared/villains/*.api

# Verify and write a snapshot
GET /people~with(com.heads.*) > ~/workshop-snapshot.json
```

Run it: `api -s workshop.api`.

## 10. Common pitfalls

- **A body on the line under its request** → `PUT /people/x` with `{ … }` on the next line is not a request with a body: `a describe block must come before the first request (a body starts on the request line)`. Start the body on the request line; it may continue below.
- **A describe block that is not first** → only comments, blank lines and `url` lines may stand above it. Under an `import`, a `sleep` or a request it stops the batch.
- **`"title": "Katalog"` in a describe block** → a warning: `title` and `description` are objects of texts by locale, `{ "sv-SE": "Katalog" }`. The batch still runs.
- **Expecting `--describe` or `-d` to show an included file's block** → both show the block of the file named on the command line only.
- **Expecting `--asserts` to list `assert` lines** → it lists `PUT /assert` bodies. The `assert` keyword is a request judged by truthiness and is not part of the list.
- **A text file as a body** → `PUT /templates/x/text @template.txt` sends the file as it is, and a text that is no JSON is answered with a parse error. Send it as a string: `@template.txt~string`.
- **A text read back with quotes around it** → `GET /templates/x/text > template.receipt` writes the JSON string, `"line 1\nline 2"`. Ask for plain text with `.txt` behind the path: `GET /templates/x/text.txt > template.receipt`. Naming the outfile `.txt` does not do it.
- **`GET /people.txt`** → `406 not acceptable`: plain text is answered for a string only.
- **A text sent to an id nothing has** → `PUT /templates/com.foo.id=<a mistyped id>/text @file~string` answers `200` and creates a template that holds the text and nothing else. A mistyped id is no error. A file that sends texts asserts something else of each template afterwards (`"api/v1/templates/com.foo.id=123/name": { "is not": null }`), which a template made by the typo fails.
- **A text read back one byte longer than it was sent** → the server ends every answer in a newline, so a text that has none at its end is read back with one. End the file in a newline and it is read back as it is.
- **Trailing comma in JSON** → server returns 500 with a parse error. JSON is strict; don't trail commas in objects/arrays.
- **A `#` with a blank in front, outside a string** → a comment from there to the end of the line (`GET /x # note`). A body that is not JSON and holds ` #` (`PUT /x a # b`) loses what follows; quote it (`"a # b"`) or send it as an `@file`.
- **A chain broken over two lines** → `GET /x ||` with the `PUT` on the next line is an error. Write the chain on one line; a body may still span lines. Several lines behind a `&&` or `||` are a group: `GET /x || (`, the lines, `)`.
- **`GET /env/==test && PUT /a {…} && PUT /b {…} && exit`** → each `PUT` is a condition for what follows it. One that answers `null`, an empty body or a `404` skips the rest, the `exit` too, and the batch carries on with the next line; and a `404` from it does not trip `-f`. Put the lines in a group: `GET /env/==test && (`, the two `PUT` lines, `exit`, `)`.
- **A group on one line** → `GET /a && ( GET /b )` is an error. The `(` ends its line, the lines of the group stand under it, and the `)` starts a line of its own.
- **`set`, `url` or `import` in a group** → an error: they are read before anything is sent, so no answer can decide over them. Put the requests that need a setting in a file of their own, with the `set` line in it, and include that file in the group.
- **Expecting `|| ( … )` to run only when the condition said "no"** → it also runs when the last request of the group in front of it answered "no" (a `404`, a `null`). End that group with a request that answers "yes", or with `exit`.
- **`exit 1`** → an error: `exit` takes no value and always ends the run with exit code 0. A run that should fail ends with an `assert`.
- **`exit` in an included file to leave that file** → it ends the whole run. To skip the rest of a file, put that rest in a group.
- **`exit` typed at the prompt** → it ends the session, as two `ctrl+c` do.
- **Piping a body that is not UTF-8** → `error: could not read the body from stdin`, exit 1, nothing sent. Send it as an `@file`.
- **Piping a JSON body with comments, or with a raw newline in a string** → it is sent as piped, and the server answers with a parse error. Only a body argument and a body in a `.api` file have comments stripped and newlines escaped. Give such a body as an argument, or put the request in a `.api` file.
- **Piping a body to a `GET`** → it is not sent. Stdin is read as a body only for `POST`, `PUT` and `PATCH` without a body argument. And `echo '{…}' | api -p PUT /x` with no terminal is an error: stdin can't be the body and the answer to `-p`. Give the body as an argument or an `@file`.
- **A response that stops before its end** → a body cut short by the server or the network, or one that nothing arrives from for as long as `--timeout`, is no answer: `The response was cut short: …` or `Timed out after …`, exit 1, with or without `-f`. Nothing is written to the outfile, a chain or an `assert` does not take it for a "no", and nothing after it is sent.
- **Unclosed brackets** → the whole run fails with `"unclosed body at end of bulk file"`. If a body looks wrong, check that `{}` and `[]` balance.
- **A method with no URI** → `api DELETE`, or a line `DELETE` in a file, is an error and sends nothing. Write the root as `DELETE /` if that is what is meant.
- **Glob with no matches** → hard error. Check the directory and pattern.
- **Include loops** → `a.api` including `b.api` which includes `a.api` is detected and refused.
- **`import … @cloddy.json` run from another directory** → the `@` path is relative to the working directory, like every `@file`, not to the `.api` file. Run from the directory that holds the JSON, or give an absolute or `~/` path.
- **`warning: import x: `@data/a.json` is test/data/a.json, … and not data/a.json`** → the imported file has that body next to it and another one from the top of its import. Imported, the line sends the first; run by its path from the top of its repository, the second. Remove or rename one of the two.
- **A unit's body that is missing, and still sent** → an `@file` of an imported file that is not next to it is read from the top of the import, where a file of the same relative path may stand. `File not found` is said only where it is in neither place.
- **`import <url>: … the repository has no `legacy` branch: the configuration can't be used with this COS`** → the import has no `ref`, its repository has release branches, and the COS says no version (it is from before `cos-base-version` and no release build) or is older than every release. Such a COS runs the repository's `legacy` branch and nothing else. Write a `ref` to run a branch all the same.
- **`its ref is `auto`, which goes by the version of the COS: there is no connection to ask`** → `--imports`, `--asserts` or `-p` read a file whose import has no `ref`, and the repository has releases. Give the connection (`api -c staging --imports file.api`), or write a `ref`.
- **Expecting an import with no `ref` to run `main` against a `develop` build** → a build from `develop` says the release it is based on, and gets that release's branch. `main` is `"ref": "main"`.
- **An alias used in an included file** → `include not found: cl/sv.api`. Aliases don't carry into includes; repeat the `import` in the file that uses it.
- **Importing a branch and expecting yesterday's run** → a branch is re-resolved every run. Pin a tag or a SHA, and check the commit in the `import …` log line.
- **`… is not in the cache, and --offline-imports fetches nothing`** → the run was told to fetch no import, and this one was never fetched on this machine, or its checkout is gone from the cache. A tag or a branch is in the cache only under the name it was fetched by: `main` is not there because the tag of the same commit is. Run once without the switch (`api --imports file.api` fetches and sends nothing).
- **Expecting `--offline-imports` to run the newest commit of a branch** → it runs the commit the branch last resolved to on this machine, and asks nobody whether it moved. That is what it is for.
- **An archive URL without `sha256`** → downloaded again on every run, and whatever it serves that day is what runs. Add the `sha256` from the `import …` log line to pin it.
- **`token_env` or another host in an imported file** → refused before anything is fetched. Import the second repository or archive from the file you run, next to the first.
- **`-s file.api GET /x`** → an error: the file is one run and the request another, and the request beside the file is neither dropped nor run after it. Give one of the two.
- **`-b https://user:password@host`** → `error: invalid value for -b: a base URL holds no user or password (user@host). Give the credential with -k or --token.` The same URL in the credentials file makes that connection unusable. A saved `url` that names no host (`""`, `"http://"`) does too: `its URL names no host`.
- **`-b 'https://host/#/orders'`, a URL copied from a browser** → `error: invalid value for -b: a base URL holds no `?` or `#`: it ends at the host, or at a path below it`. Every request's path would be put behind the `#` and sent as part of it, to `/`. The same URL in the credentials file makes that connection unusable.
- **An empty method** → `api "$METHOD" /people/x '{…}'` with the variable not set is `error: the method is empty: a request is METHOD URI [BODY]`, not a `GET`.
- **`-b ftp://host` or `-b http:/host`** → `error: invalid value for -b: … (a base URL starts with http:// or https://, not ftp://)`. A base URL is `http://` or `https://`, or a host with no scheme at all. The same URL in the credentials file makes that connection unusable, with the same reason.
- **`"auth_type": "bearer"` in the credentials file** → `The connection "x" can't be used: its auth_type "bearer" is not "key", "token" or "oauth2".` A bearer token is `"token"`. The three names are read in any case.
- **`url has localhost:5000/`** → matches nothing: `has` compares text with the base URL as the client has it, which ends at the host. `url is` reads its value as a base URL, so a trailing `/` or `/api/v1` there is fine.
- **A `\` in a URI** → sent as `%5C`. It is not another way to write `/`, so the escaped quote in `~where(name="a \" b")` arrives as `%5C%22`.
- **`-t abc.app.heads.com`, `-t https://abc.app.heads.com`** → `error: invalid value for -t: a tenant is one name …`. `-t` takes the name alone (`-t abc`); a host or a URL goes behind `-b`, or behind `-c` to choose the connection saved for it.
- **`-t <token>`, `-t` in front of a request** → `-t` is a tenant. A bearer token is `--token` and has no short option; streaming is `--stream` and has none either.
- **`--assert`, `--no-streaming`, `API_STREAMING`, `--install-syntax`** → the names up to 3.4.4, now `--asserts`, `--no-stream`, `API_STREAM` and `--install-editor`. The old options are `error: unexpected option …`; the old variable is not read, so set `API_STREAM`.
- **A body that ends in `…` in the log of `-s`** → the log is at a terminal, where a request is one row. The whole body was sent. Read it with `-p`, or pipe the log (`api -s seed.api | cat`).
- **`-m` to print a describe block** → that is `-d` now. `-m` is parameter mode: it asks for, or writes from a file, what a failed `PUT /assert` lacks.
- **`-m params.txt seed.api`** → `params.txt` is taken for the file to run. A parameters file behind `-m` is named `.json`; any other name is written `-m @params.txt` or `--param=params.txt`.
- **`-m '[1, 2]'`, `-m name=Johnny`** → taken for what is run. Parameters on the command line are one JSON object of path: value, `-m '{ "api/v1/…/name": "Johnny" }'`, or a list of such objects.
- **`"/people/x/name"`, `"/api/v1/people/x/name"` or `"people/x/name"` as a key of parameters** → `… is not a path from api/`, and nothing is sent. Up to 3.5.4 a parameters file read those spellings. A key is the path as an assertion writes it: `"api/v1/people/x/name"`, with no `/` in front.
- **A parameters file for a run under `--me`** → its keys say the whole path, `api/me/v1/…`, as the assertions of such a run do.
- **A JSON object pasted into a field of `-m` that fills other fields** → its keys begin with `api/`, so it is parameters. An object that is the value of one field has other keys, and is typed into the field.
- **Pasted parameters that end the form** → every field had a value by then, and the form ends as on enter in its last field: a suggestion that was filled in is written too. Empty a field first (`ctrl+u`) to be left in the form.
- **A second parameters file that is taken for the file to run** → `-m a.json b.json seed.api` runs `b.json`. Each file stands behind a `-m` of its own: `-m a.json -m b.json seed.api`.
- **Expecting a typed value in the tool's parameters file** → what is typed is saved to the first file of the command line and to no other. Give the file that is to be filled in first, and a file that must stay as it is behind it.
- **A value of a second parameters file that is not written** → a file in front of it, or a `-m '{…}'`, has a value for the path. The first file that names a path counts.
- **Expecting a value given with `-m '{…}'` in the parameters file afterwards** → it is not saved there: it was said for one run. Only what is typed in the form is saved.
- **Expecting `-m` to ask in CI** → without a terminal nothing is asked: the values of the parameters file and the defaults of the assertions are written, and what the assertion answers after that stands. Give every other value in the file, and run with `-f` so that a value that is missing stops the run.
- **A `default` beside `"is not in": ["Pending"]`** → the assertion fails on a value that is there, and the default is not written over it: `warning: the default of … was not written: the path holds a value`, and the `409` stands. Beside a `default`, name only what the path holds when it holds nothing: `null`, `0`, `""`, `[]` or `{}`.
- **A `default` of `true` for a switch that reads `false`** → not written: `false` is a value somebody may have set. Give the value in the parameters file.
- **A parameters file that changed in CI** → a default that the run wrote, and that holds, is saved to the first parameters file, with a terminal or without one (`> params.json (1 value)`). Give CI a file it may write to and that is kept, or the next run against another environment generates another value.
- **A `default` that was changed and is not written** → the parameters file has a value for its path, saved when an earlier run wrote the default, and a value of the file comes first. Take the member out of the file.
- **Expecting a generated secret in the parameters file** → the default of a secret is written, and saved only under `--save-secrets`. Without it stderr says `1 secret not saved, see --save-secrets`, and another environment gets a key of its own.
- **A `default` in a file run without `-m`** → nothing writes it: the run stops at the `409` under `-f`, or carries on past it. A file whose assertions carry defaults is run with `-m`.
- **A `default` that is asked for in the form although it was written** → it was refused, or its assertion still fails with it (`written, and it is still not as asserted`). Or the server answered none: it is from before the key, or the default resolved to nothing.
- **Enter through the form of `-m` with suggestions filled in** → each is written as its field is confirmed. Empty a field (`ctrl+u`) to leave its value as it is.
- **Esc in the form of `-m` to take back what was typed** → a value is written when its field is confirmed, and esc does not write the old one back. It only leaves the fields that were not confirmed as they are.
- **A field of `-m` that flashes for every value** → its assertion can't hold for that path alone: it compares with another value that is not set yet (`same as`, a `$prior` selector). Pass the field with `↓`, set the other one, and come back.
- **A parameters file that changed after a run** → `-m params.json` saves what was typed in the form to the file, and says so (`> params.json (2 values)`). Run with `-m` alone to be asked and have nothing saved.
- **A value that is gone from the parameters file** → a value typed for its path in the form was not as asserted, or was refused, and the file's own was taken out with it (`> params.json (1 value removed)`). The server holds what was typed last.
- **Expecting a typed secret in the parameters file** → it is not saved, and is asked for again on the next run. `--save-secrets` saves it, in plain text.
- **`-m new.json` to start a parameters file** → `File not found`. Make it first (`touch new.json`): an empty file is one with no values yet.
- **Asserting `…/name/length/>=3` to check a length** → it is compared, but its path is no value: a failure has no suggestion and `-m` can't ask for it. Assert the value's own path, with the condition in an `@if`: `"is not in": [null, { "@resolveValue": "$this", "@if": "$this/length/<3" }]`.
- **An `@if` with the condition the value should meet** → the assertion then fails for the right values. The `@if` of that alternative is the condition that makes the value wrong.
- **`$this/!!^.+$`, `{2}` in a pattern** → a `+` is written `%2B` (as it is, the request answers `400`: the selector addresses nothing), and a quantifier in braces is not read at all: the assertion fails for every value.
- **`"@resolveValue"` beside `is`, on the assertion** → `400`: a directive stands where a value does, `"is": { "@resolveValue": "…" }`. And `{ "@resolveValue": "5" }` addresses nothing: a number is `{ "@value": 5 }`.
- **A path in the form of `-m` that says `this server did not read the `@resolveValue` of the assertion`** → the server is from before directives were read in an assertion, and sent the directive back as written. The client does not write it. Run against a server that reads them.
- **Typing `"Ann"` with its quotes for a name in the form of `-m`** → the quotes are part of the name, and it shows as `""Ann""`. A value whose type is a string is the text that is typed, and the form draws the quotes around it.
- **A key pasted into the form of `-m` that stops at `treat inline \n as line breaks?`** → it was copied as one line with `\n` written out. The cursor is on yes there, and the text is shown as yes makes it: enter, or `y`, says so. Nothing was written before that.
- **A path that the form of `-m` asks `treat inline \n as line breaks?` about** → `C:\new` and `C:\Users\name` have a `\n` in them. The cursor starts on no for such a text: enter, or `n`, says so, and the text is written as it is typed.
- **Enter at `treat inline \n as line breaks?` that took the wrong answer** → enter takes the answer that is marked, and which one the cursor starts on goes by the text: yes for a `\r\n`, a `-----BEGIN` or three `\n` or more, and else no. The rows over the question show the text as the marked answer makes it. Empty the field (`ctrl+u`) and type it again to be asked again.
- **Expecting yes to read `\t`, `\"` or the quotes around a pasted string** → only `\n` and `\r\n` are read. A key copied out of a JSON file in its quotes keeps them: copy what is between the quotes.
- **The form of `-m` that does not end on enter in its last field** → a field above holds a text with a `\n` it was not said of (a red block stands behind it), and the cursor went to its question. Answer it, or empty the field (`ctrl+u`).
- **A key that is one long line on the server, written by a client up to 3.5.12** → the form dropped the line breaks of a paste, and wrote a `\n` that was written out as a backslash and an `n`. Paste it again.
- **A pasted key that is confirmed halfway, on a terminal without bracketed paste** → such a terminal sends a pasted line break as enter. Paste the key as one line with `\n` written out, and say yes to the line breaks.
- **`-b` alone, expecting the default connection's key** → none is sent, and the request is answered `401`. Add `-k`, or `-c <name>` to lend that connection's credential to the other host.
- **`"token_env": "<the token>"`** → rejected or reported as an unset variable. It takes the *name* of an environment variable, so the secret stays out of the file.
- **`import dir cl { "path": "cl" }`** → `import alias … clashes`. An alias can't share its name with a file or directory next to the `.api` file; name the alias something else.
- **Seeding from a plain `GET`** → the response carries `identifiers.key`, a database key of the environment it was read from. Written elsewhere it is refused (`400 failed indexing`: a `key` that names nothing). Read it with `--export <external-id>`, which takes the key out and keeps a lone one as `key?` and under the name.
- **Writing an export to a server without `key?`** → `400 failed coercion`, `The key 'key?' is not a valid namespaced key`, as soon as the export holds a record that had only a key. Such an export needs a server that knows the optional key.
- **A `set` line and an included file** → the line is for its own file only: `shared/users.api` included under `set { "export": … }` is not exported, and under `"fail-fast": true` a failed request in it does not stop the batch. Put the `set` line in the included file as well, or run with the option (`--export`, `-f`), which applies to every file.
- **A `set` line under its option** → the command line wins: under `--export` the name in a `set` line's `"export"` is not used, and `"include-nulls": false` under `-i` turns nothing off. The batch log notes `↳ ignored: … is set`.
- **`set { "nulls": true }`, `set { "key": … }`** → `unknown setting`. A setting has the name of its long option (`include-nulls`), in lower case, and only `export`, `include-nulls`, `fail-fast`, `ndjson`, `raw`, `stream` and `timeout` are settings.
- **`export com.heads.seedID` as a line** → `not a request or .api file: export`. The line is `set { "export": "com.heads.seedID" }`.
- **`set include-nulls`, `set export off`, the lines 3.4.0 read** → ``a `set` line takes a JSON object: write `set { "include-nulls": true }` ``. A setting is a member of an object now; the message has the line to write.
- **Expecting `set { "raw": true }` to turn the other settings off** → it changes `raw` and nothing else. Turn a setting off by naming it with `null` or `false`.
- **`set @settings.json` run from another directory** → the `@` path is relative to the working directory, like every `@file`, not to the `.api` file.
- **`"timeout": "30"`, `"include-nulls": "on"`** → refused: seconds are a number and a switch is `true` or `false`.
- **`--timeout` as a limit on how long an export may take** → it is not one. The timeout is how long the client waits for the answer and then for more of its body: a response that keeps arriving is read to its end, however long that takes.
- **`"timeout": null` to wait for ever** → `null` is the default of ten minutes. No timeout is `"timeout": 0`.
- **Expecting secrets in an export** → the API masks them (`********`) and `--export` leaves the member out, and warns where (`warning: response had masked data, left out at …`). A password, an API key or a client secret has to be set separately. Read without the masked members (`~just`, `~without`) and the warning is gone.
- **Expecting `null` where an export had a masked value** → up to 3.3.1 it was written as `null`, and a `PUT` of that export cleared the secret where it was read. The member is now not in the export at all, so a write leaves the secret as it is.
- **`-p` or `confirm` without a terminal** → up to 3.3.1, end of input was read as Enter, so an unattended `api -sp file.api` or a `confirm` gate sent everything. From 3.4.0 it sends nothing and exits 1 with `aborted (could not read confirmation)`. Pipe the answer (`yes | …`, `echo n | …`); a program read from stdin (`api -a -`) has no stdin left to answer with.
- **Collecting with `>>` and expecting the errors in the file** → a non-2xx body is not appended: the file keeps what it had, and `>> file (not appended)` is printed under the status line. A `> file` does take an error's body when the run has no `-f`.
- **A `>` with nothing behind it** → `GET /x >` is an error (``a `>` or `>>` needs a path to write to``), not a request with the body `>`.
- **Expecting a failed request to stop a batch** → it doesn't, unless the line is an `assert`, a chain or a poll, or the run has `-f`. A plain `PUT /assert {…}` that answers 409 is logged and the next line runs. Run with `-f`.
- **Chaining on `PUT /assert`** → a passing `/assert` answers `200` with `null`, which is falsy, so `PUT /assert {…} && …` skips what follows and `assert PUT /assert {…}` fails on a pass. Write it on its own line and run with `-f`.
- **`assert` on a list endpoint** → `[]` is truthy, so `assert GET /people~where(x)` passes even when nothing matches. Assert a `~count` or a single item by identifier instead.
- **A slashless URI on its own line in a `.api` file** → `api/v1/people` alone is read as an *include* path and fails with `include not found: api/v1/people`. Write `GET api/v1/people`, or lead with the slash: `/api/v1/people`.
- **`sleep while` that never ends** → `[]` and `{}` are truthy, so `sleep while GET /people~where(x)` loops forever once the list is merely empty. Poll a `~count` (or a single scalar field) instead, so the answer can become `0`/`null`.
- **`https://` to a server with a self-signed or private certificate** → `The certificate of <host> is not trusted: it is not signed by a public certificate authority.` The client trusts the public authorities compiled into it and nothing from the machine, so such a certificate can't be made to pass; use `http://` for a local server. `Is COS running on <host>?` is kept for a host that did not answer at all.
- **A server that redirects a request round in circles** → `Too many redirects from <host>: the request was never answered.`, exit 1, in a batch as at the prompt. A redirect that ends is followed: a 307 or 308 arrives as the request it was, with its method, body and `Authorization`. The `Authorization` goes along only to the same scheme, host and port: a redirect from `http://` to `https://`, or to another host, arrives without the credential and is answered `401`. Give the address it leads to with `-b`. A 301, 302 or 303 is followed for a `GET` or a `HEAD` only.
- **A `PUT` logged with `301 Moved Permanently`** → the write was not done: the server (or a proxy in front of it) wants it somewhere else, often `https://` or without a trailing `/`. Send it to the address in the answer's `Location`. Run with `-f` to have a batch stop there.
- **A `#` in an identifier** → `DELETE /people/com.x.id=A#1` deletes `A#1`: the `#` is sent as `%23`. With a blank in front it is a comment (`DELETE /people/com.x.id=A #1` deletes `A`).
- **A response with bytes that are not of its charset** → the text shown and written has U+FFFD (`�`) in their place, and stderr says so once for that response: `WARNING: the response held bytes that are not valid UTF-8: each is now U+FFFD (�)`. It is said with `-s`, for one request as in a batch, since it is about the data; not for an `assert` or a poll, whose body goes nowhere, nor for a line of a silent batch without an outfile. At the prompt it shows in the hint line, and for a request of a file, a block or a chain as a `↳` note under it too. `--stream` to a file writes the bytes as they came, so nothing is replaced there.
- **`API_CREDENTIALS_FILE` without `--no-keychain`** → the variable is ignored and the keychain is read instead. A path that names no file fails as silently: no warning, just `Error: no base URL specified`. A file that is there but malformed is reported (`WARNING: could not read …`).

## 11. Tips for agents

- Write anything you need to read back to a file (`> /tmp/step.json`); see §4.
- Keep one logical operation per request line; let the bracket accumulator handle multi-line bodies.
- Use `@file`/`@glob` for large bodies instead of inlining huge JSON blobs.
- Keep a text that a member holds (a receipt template, an e-mail body) in a file of its own and send it with `@file~string`: no quote or newline has to be escaped by hand, and `GET …/text.txt > file` reads it back as the same file (end the file in a newline: the server ends its answer in one).
- For repeated boilerplate, factor it into a `shared/` directory and use includes.
- To do one thing per environment, branch on a request with a group for each case and end each with `exit`: `GET /about/env/==dev && (`, the lines, `exit`, `)`. What stands under the last group is then what runs when none of them did.
- When generating files programmatically, prefer compact single-line JSON bodies — they're easier to grep and diff.
- Use silent batch mode (`-s`) when you want to verify that a long seeding script worked without drowning in response bodies.
- To move data between environments, read it with `--export com.heads.seedID` (or under a `set { "export": "com.heads.seedID" }` line in the `.api` file) into a file and `PUT` the file. Use the same identifier name every time, so a record exported twice is one record. The same file can be written back where it was read: a record is found by its identifiers, and one that had only a key by its `key?`.
- A file that only works with a setting should say so itself: `set { "fail-fast": true }` above its `PUT /assert` lines, `"include-nulls": true` in a file whose output is applied elsewhere. It then runs the same by hand as from a tool.
- Add `-f` (`-sf`) so a failed request stops the batch: check the exit code, and on failure read the error body from the end of stdout (everything after the last `└─HTTP/1.1 …` line; it is usually several lines of JSON). Without it a batch exits 0 however many plain requests failed.
- Open a file with a [describe block](#describe-block) (`title`, `description`, `docsLink`) so a tool or a person can tell what it does; read one with `api --describe file.api`, which sends nothing.
- A key or a certificate is pasted into the form of `-m` as it is, in its lines or as one line with `\n` written out. In a parameters file it is a JSON string, one line with `\n`: nothing asks there, since JSON says what it means.
- At the form of `-m` with values that should have been set, don't type them one by one: paste the parameters, the whole file or more than one of them in a list, and each field takes its own.
- For a value that is generated and must be the same everywhere (a key that two environments share), give its assertion a `default` that generates it and run every environment with the same parameters file, `--save-secrets` beside it where the value is a secret: the first run generates and saves it, and the others write what the file has.
- A parameters file need not be written by hand: `touch params.json` and one run of `api -sm params.json file.api` at a terminal saves what is typed in the form to it.
- To give a file's `PUT /assert` what it lacks without a terminal, write the values in a JSON object of path: value and run `api -sf -m params.json file.api`: each value is written to its path only where the assertion fails on it, and the run stops with the `409` on stdout when something is still missing. A value with a sensible default need not be in that file: give its assertion a `default`, and name the path in the file only where an environment wants another value. The run saves the default it wrote to the file, so the file then says what the environment got. One or two values need no file: `api -sf file.api -m '{ "api/v1/…/name": "Johnny" }'`, also beside a file, whose value for the same path it comes before.
- A tool that runs a file for a person hands its own values over in a parameters file behind the person's: `api -sm params.json -m tool.json file.api`. The person's file wins where it has a value, what they type is saved to it, and the tool's file is never written to.
- To see what a file checks without running it, `api --asserts file.api` prints every `PUT /assert` body it sends as one JSON array.
- Lay a file you wrote or changed out with `api --format file.api` before handing it over: it changes blanks only, and what it prints is what an editor's format command would make of the file.
- When someone asks for `.api` highlighting or completions in their editor, it is `api --install-editor <editor>`. Don't copy a grammar out of `editors/` by hand: the client holds the one that matches it.
- When someone asks for tab completion of `api` in their shell, it is `api --shell-completions <shell>`, loaded by the shell's own startup file.
- Leave the `ref` out of an `import git` of a configuration that has a branch for each COS release (`cos-config`): the line then follows the COS, and the log says which branch it took. Write a `ref` only to pin a run to one.
- To read a file of an import yourself, ask `api --imports file.api` for the directory its alias stands for. Don't rebuild a path into the import cache: its layout is the client's own.
- Run with `--no-keychain` and an absolute `API_CREDENTIALS_FILE` so nothing depends on an unlocked keychain or on the working directory.

# Syntax highlighting, completions and formatting for `.api` files

The grammars for the `.api` batch files that `AGENTS.md` describes, one folder
per editor format, and beside each what makes its editor complete and format. They are
compiled into the client, which installs them:

```sh
api --install-editor sublime    # Sublime Text
api --install-editor vscode     # VS Code
api --install-editor cursor     # Cursor
api --install-editor rider      # Rider and the other JetBrains IDEs
api --install-editor vim        # Vim
api --install-editor nvim       # Neovim
api --install-editor nano       # GNU nano (no completions)
```

Run it again after the client is updated: it replaces what it wrote before.

| Folder | Format | Read by |
|---|---|---|
| `sublime/` | `API.sublime-syntax`; `api_completions.py`, a plugin for completions and formatting; `API.sublime-commands`, its entries in the command palette | Sublime Text |
| `vscode/` | a VS Code extension around `syntaxes/api.tmLanguage.json`, a TextMate grammar, with `extension.js` for completions and formatting | VS Code, Cursor, and JetBrains IDEs as a TextMate bundle (the grammar only) |
| `vim/` | `syntax/`, `ftdetect/` and `ftplugin/` of a Vim package; the last holds the omni completion and the format command | Vim, Neovim |
| `nano/` | `api.nanorc`, the rules of a nano syntax; the install adds the `formatter` line, which names a script it writes | GNU nano |

## What each editor gets, and where

| Editor | What is written | What is left to do |
|---|---|---|
| Sublime Text | `API.sublime-syntax`, `api_completions.py`, `API.sublime-commands` and `api_client.json` in `Packages/User` of Sublime's data folder | nothing |
| VS Code, Cursor | `~/.local/share/api/editors/commerceos-api.vsix`, then installed with `code --install-extension` (`cursor --install-extension`) | nothing when the editor's command is on the `PATH`. Otherwise: *Extensions: Install from VSIX…* in the command palette, and choose that file |
| Rider | the extension's folder, `~/.local/share/api/editors/commerceos-api`, and a language server for LSP4IJ, `~/.local/share/api/editors/commerceos-api-lsp/template.json` | once each: *Settings → Editor → TextMate Bundles*, `+`, and choose the first folder; then the steps under [Rider](#rider). The IDE reads the bundle where it is, so a later install needs no second visit |
| Vim | `~/.vim/pack/commerceos/start/api/` (`~/vimfiles/…` on Windows) | nothing; it needs `syntax on` |
| Neovim | `~/.local/share/nvim/site/pack/commerceos/start/api/` (under `$XDG_DATA_HOME` when set; `nvim-data` on Windows) | nothing |
| nano | `api.nanorc` and `format.sh` in `~/.local/share/api/editors/nano`, and one `include` line in the nanorc that nano reads (`~/.nanorc` where there is none) | nothing |

A file of the same name that is already there is replaced: an
`API.sublime-syntax`, an `api_completions.py` or an `API.sublime-commands` of
your own in `Packages/User` is this one afterwards.

## What is highlighted

The Sublime syntax is the reference; `sublime/README.md` lists its scopes. The
TextMate grammar is a port of it with the same scope names, and marks the same
things as errors (`invalid.illegal.*`): what would stop a batch before
anything is sent. It differs in three places:

- A JSON key has `support.type.property-name.json` as well, the scope VS Code
  themes colour a key by. A known member of a describe block, an import or a
  `set` line has it too, and so the colour of any other key, as in Sublime.
- A second describe block that comes before the first request is not marked.
- A bare JSON scalar is coloured as a body wherever it stands as a word of
  its own behind a request, not only right behind the URI.

The Vim syntax colours what a line is (method, URI, directive, body, comment,
outfile) and marks no errors.

The nano syntax follows the Vim one as far as it can. nano has only regular
expressions, each painted over the ones before it, and most see one line at a
time: a line in a string over several lines is told from a request, but a `#`
with an odd number of quotes behind it is taken to stand in a string, and an
include is coloured only when its name ends in `.api`.

nano has no themes either. The other grammars name what a part is and leave
its colour to the theme of the editor; the nano syntax has to name the colour.
It has those of Monokai, as that theme colours the Sublime Text syntax, with
methods bold and URIs plain in the text colour of the terminal. They are for a
dark background, and need a terminal of 256 colours: in one with fewer, nano
shows bold methods and no colours. To have others, change the colours in
`api.nanorc` (an install writes that file anew).

## Completions

No editor decides what to offer. Each asks the client, with the text of the
file and the place of the cursor, and shows the answer:

```sh
api -r --complete seed.api --at 42 < seed.api
```

`AGENTS.md` has what is offered where, and the document it is answered with.
A change to what a `.api` file can hold is therefore a change in the client
alone, and an editor offers what the client that is installed reads.

| Editor | What asks | How it is asked for | Another client than the one that installed |
|---|---|---|---|
| Sublime Text | `sublime/api_completions.py` | as you type, and `ctrl+space` | the setting `api_binary` |
| VS Code, Cursor | `vscode/extension.js` | as you type, and `ctrl+space` | the setting `commerceosApi.binary` |
| Vim, Neovim | `ApiComplete` in `vim/ftplugin/api.vim`, the `omnifunc` | `ctrl+x ctrl+o` | `g:api_binary` |
| Rider | the client itself, as a language server (`api --lsp`), through LSP4IJ | as you type, and `ctrl+space` | the command of the server, in the IDE's settings |

- **Which client is asked.** The one the editor's setting names; else the
  one that installed, whose path the install writes beside what it installs
  (`api_client.json` for Sublime Text, `client.json` in the extension,
  `g:api_installed_client` in `plugin/api.vim` of the Vim package); else,
  where that one is gone, the `api` on the `PATH`. The installing client
  goes before the `PATH` because what is there may be an older client that
  lacks `--complete` or `--format`, and an editor falls back without a word
  when it gets no answer. So: install with the client the editor should
  use. A client built in this repository (`target/debug/api
  --install-editor sublime`) is asked until it is cleaned away.
- An editor that was not started from a shell may have no `PATH` to speak
  of. Where the installing client is gone, the Sublime plugin and the
  extension look where a client is usually installed (`/opt/homebrew/bin`,
  `/usr/local/bin`, `~/.cargo/bin`, `~/.local/bin`).
- The client is asked in the project (workspace) folder the file is in, and
  without one in the directory of the file: that is what an `@file` and an
  outfile are completed from. Vim asks in its own working directory.
- A client from before `--complete`, or none at all, is no error: the editor
  completes as it does in any file.
- Vim has no snippets, so a member is written with its value as it stands
  (`"include-nulls": true`) and an operator up to its parenthesis.
- nano has no plugins, so nothing in it can ask: it gets no completions.

## Formatting

No editor has rules for this either: each hands the text to the client and
takes what comes back.

```sh
api --format - < seed.api
```

`AGENTS.md` has what is laid out how. Only blanks outside strings change, so
a file runs as it ran.

| Editor | How it is asked for | A line for each member (`--expand`) |
|---|---|---|
| Sublime Text | *API: Format* in the command palette; the command is `api_format`, for a key binding | *API: Format, a line for each member* (`"args": { "expanded": true }`) |
| VS Code, Cursor | *Format Document*, and format on save when that is on | *CommerceOS API: Format, a line for each member* in the command palette |
| Vim, Neovim | `:ApiFormat`; `gq` for the lines it is given (`gggqG` for the file) | `:ApiFormat!` |
| Rider | *Reformat Code*, through the language server | not there |
| nano | `ctrl+t ctrl+o`, its Formatter. Not on Windows, nor where the home directory has a blank in its path | not there |

A key binding in Sublime Text:

```json
{ "keys": ["super+enter"], "command": "api_format", "context": [{ "key": "selector", "operand": "source.api" }] }
```

A client from before `--format` changes nothing: Sublime Text says so in its
status bar, Vim under the window, and VS Code makes no edit.

## Rider

A TextMate bundle colours a file and does nothing else, and the client has
no JetBrains plugin. Completions and *Reformat Code* come from the client as
a language server (`api --lsp`, see `AGENTS.md`), through
[LSP4IJ](https://plugins.jetbrains.com/plugin/23257-lsp4ij), a free plugin
that runs a language server it is given. Once:

1. Install LSP4IJ: *Settings → Plugins → Marketplace*.
2. *Settings → Languages & Frameworks → Language Servers*, `+`.
3. Under *Template* choose *Import from custom template...* and the folder
   `~/.local/share/api/editors/commerceos-api-lsp`, and confirm.

The folder holds one file, `template.json`: the name of the server, the
command that starts it and the files it is for (`*.api`, by name, so that
the TextMate bundle goes on colouring them). The command is the client by
the path `--install-editor rider` was run as, since an IDE that is started
from the Dock has no `PATH` to find `api` on. When the client has moved, run
the install again and import the folder again, or change the command in the
server's settings.

`cargo test --test editors` holds a session with the language server, message
by message. It has not been run inside a JetBrains IDE by the tests: what
LSP4IJ makes of it is seen in the IDE.

## Changing a grammar

`sample.api` holds one line of every construct, the errors included. The four
grammars follow one syntax, so a change to it is a change to all four.

```sh
cargo test --test editors
```

holds the Sublime syntax to `sample.api` (through `syntect`, which reads the
same format), checks that it finds no error in any `.api` file of this
repository, and holds `--install-editor`, `--complete` and `--format`. Each
caller of the two is run where its interpreter is on the `PATH`, and a
session is held with `--lsp`: the Sublime
plugin by `python3`, the extension by `node` against a `vscode` module of
the test's own, and the omni completion in `vim` itself. The TextMate grammar has no parser
in Rust. Its tokens for `sample.api` are kept in `sample.api.snap`, and Node
compares them:

```sh
npx -p vscode-tmgrammar-test vscode-tmgrammar-snap \
    -g editors/vscode/syntaxes/api.tmLanguage.json -s source.api editors/sample.api
```

Add `-u` to write the snapshot again after a change that was meant, and read
its diff. `cargo test --test editors` fails when the snapshot is of another
`sample.api` than the one that is there, when the two grammars mark
different text as an error, and when the grammar has changed since the
snapshot was written: `sample.api.snap.sha256` holds the SHA-256 of the
grammar the snapshot is of, so put the new one there after writing it again
(`shasum -a 256 editors/vscode/syntaxes/api.tmLanguage.json`).

The Vim syntax is held to `sample.api` too: where there is a `vim` on the
`PATH` the tests ask it for the group of each construct, and everywhere they
check that every group the file names is one it defines. To look yourself,
open `sample.api`, or ask for the group under the cursor:
`:echo synIDattr(synID(line('.'), col('.'), 1), 'name')`.

The nano syntax is held to `sample.api` by nano itself, where GNU nano and
`python3` are on the `PATH`: the test runs it in a terminal of its own and
reads the colours off the screen. Elsewhere that test is skipped.

## The extension outside the client

`vscode/package.json` has version `0.0.0`: `--install-editor` puts the
client's version in, so that an editor takes the extension of a newer client
for an update. The `.vsix` that `api --install-editor vscode` writes is a
complete extension and can be attached to a release as it is: the
`client.json` in it names a client of the machine that packed it, and on a
machine that has no client there the extension asks the `api` on the `PATH`. It is not
published to the VS Code Marketplace or to Open VSX.

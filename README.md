# Stylit

Luau compiler and VM obfuscator. Version **2.2.3**, package **Format 15**.
Source macros use the `LF_` prefix.

idk why but i dont need luau obfuscator anymore.

⚠️ this project was made with ChatGPT, Claude and Gemini.

- [Build and usage](#usage)
- [CLI options](#options)
- [VM and constants](#architecture)
- [Anti-tamper templates](#anti-tamper)
- [Verification](#verification)
- [Macro reference](#macros)

<a id="usage"></a>
## Build and usage

```powershell
cargo build --release
.\target\release\stylit.exe obfuscate input.luau -o output.luau -t roblox -p hardened
.\target\release\stylit.exe --help
```

Commands:

```text
stylit obfuscate INPUT -o OUTPUT [OPTIONS]
stylit inspect tokens|ast|ir INPUT
stylit run INPUT
stylit help [obfuscate|inspect|run|legacy]
stylit version
```

`run` uses the reference interpreter for debugging. `build` is an alias for
`obfuscate`. The shortcut `stylit INPUT -o OUTPUT` also
works. Build options can appear before or after the input. Long options accept
both `--name value` and `--name=value`; options taking a value may appear once.
The compiler rejects unknown options, missing or invalid values and conflicting
modes before reading source or generating output.

```powershell
# Named input, short options and smaller output.
.\target\release\stylit.exe build -i input.luau -o output.luau -t roblox -p hardened --compact

# Mode options instead of separate enable/disable flags.
.\target\release\stylit.exe obfuscate input.luau -o output.luau --cff=light --syntax=modern --native=deny

# The input must register LF_PAYLOAD_LOADER.
.\target\release\stylit.exe obfuscate loader.luau -o client.luau --payload server.payload

.\target\release\stylit.exe inspect ir input.luau
.\target\release\stylit.exe run input.luau
```

Builds write the protected script and `<output>.security.json`. A source using
`LF_PAYLOAD_LOADER` also writes `<output>.payload`, unless `--payload` selects a
different filename. Regenerate the loader and its payload together.

<a id="options"></a>
## CLI options

| Option | Values / behavior | Default |
| --- | --- | --- |
| `-i`, `--input PATH` | Named input instead of the positional input. | Required input |
| `-o`, `--output PATH` | Protected output path. | Required |
| `-t`, `--target TARGET` | `sandbox`, `roblox`; selects runtime and checks. | `sandbox` |
| `-p`, `--preset PRESET` | `fast`, `balanced`, `hardened`. | `balanced` |
| `-s`, `--seed U64` | Unsigned 64-bit decimal layout seed. | Fresh layout seed |
| `--compact` | Omit optional ordinary-code decorations. | Off |
| `--cff MODE` | `heavy`, `light`, `off`. | `heavy` |
| `--vm MODE` | `standard`, `intense`; intense adds VM processing layers. | `standard` |
| `--anti-tamper MODE` | `on`, `off`; explicit runtime-check callbacks still run when off. | `on` |
| `--native POLICY` | `allow` explicit native exemptions, `deny` them, or `virtualize` user exemptions. Built-in check exemptions are preserved. | `allow` |
| `--syntax MODE` | `classic`, `modern`; modern adds supported loop bindings/helper attributes. | `classic` |
| `--format MODE` | `minified`, `multiline`; supplied anti-format checks may reject multiline output. | `minified` |
| `--comments` | Add random inline VM structure comments. | Off |
| `--art PATH` | Artwork file; empty disables artwork. Normalized limit: 64 KiB. | Bundled lookup |
| `--payload PATH` | Server payload path; requires `LF_PAYLOAD_LOADER`. | `<output>.payload` |
| `--map PATH` | Write an application debug map for authorized debugging. | Off |
| `--lint-style` | Print repeated-line diagnostics without changing output. | Off |
| `--test-deterministic-crypto` | Test-only deterministic keys; requires an explicit seed. Never distribute these artifacts. | Off |
| `-h`, `--help` | Show help; also accepted after subcommands. | |
| `-V`, `--version` | Show the compiler version. | |

A fixed seed controls layout decisions; production encryption keys still use
fresh system randomness. The additional modern syntax mode does not change the
established scalar `const` spelling.

Without `--art`, lookup checks `src/assets/art.txt` in the working directory,
then `src/assets/art.txt` beside the executable, then the bundled artwork.

### Compatibility

The previous positional form `stylit INPUT OUTPUT [legacy flags]` and inspection
flags `--dump-tokens`, `--dump-ast`, `--dump-ir`, `--run-ref` remain accepted.
Run `stylit help legacy` for their complete option list. Their precedence remains:
explicit `--preset` overrides `--hardened`; `--roblox` overrides `--target sandbox`;
`--sensitive` overrides native policy; `--no-antitamper` overrides `--antitamper`.
Use the mode options above for new commands.

<a id="architecture"></a>
## VM and constants

- **VM1:** executes built-in checks and startup callbacks, then derives numeric
  key words required to open the application payload.
- **VM2:** serves protected constant reads; strings use its hex return contract.
- **VM3:** executes the application using two ISA families with four modes each.
  CFF and indirect branch routing are enabled by default.

Repeated ordinary constants decode lazily after execution reaches them. Eligible
string caches belong to one function invocation and expire at the last use or
an edge with no future use. `LF_ENCSTR`, `LF_ENCNUM` and
`LF_PROTECT_VIRTUALIZE` retain their uncached protected paths.

Ordinary strings longer than 500 bytes use the fast, weaker decoder to limit
startup work. Explicit protected strings/functions retain their stronger path.
Native exemptions have native code and ordinary native value lifetimes.

Compact output retains the VM families, environment traps, constant protection,
expiry and protected macros while omitting optional ordinary-code decorations.
Intense VM structure adds processing and output size. Runtime owners can observe
values during execution.

<a id="anti-tamper"></a>
## Anti-tamper templates

| File | Purpose |
| --- | --- |
| `src/antitampers/base.luau` | Sandbox checks. |
| `src/antitampers/roblox.luau` | Roblox checks. |
| `src/antitampers/fallback.luau` | Failure response, also used by `LF_CRASH()`. |

Each template declares `local LF_ANTI_TAMPER_FLAG` and
`local LF_ANTI_TAMPER_CHECKPOINT` without initializers. Standalone checkpoint
calls compile into key-witness steps with no function-call overhead. Keep them
on the intended success paths and retain the final `return LF_ANTI_TAMPER_KEY`.

`--[[CUSTOM_ANTI_TAMPER]]` is the insertion marker for registered
`LF_RUNTIME_CHECK` callbacks and must appear once when custom checks exist.
Custom checks must return `true`. Other comments have been removed while
preserving tokens, string contents and line numbers used by debug checks.

The compiler embeds the templates and fallback. Rebuild it after editing them,
then regenerate protected output and its matching payload. The current fallback
loops indefinitely; use bounded processes to test rejection or `LF_CRASH`.
See the [template example](#macros--anti-tamper-template-markers).

<a id="verification"></a>
## Verification

```powershell
cargo test --quiet -j1
cargo build --release
$env:STYLIT_ROLE_FIXTURES = '1'
cargo test --quiet -j1 antitamper::numeric_marker_tests::numeric_keys_depend_on_explicit_success_markers -- --exact
Remove-Item Env:\STYLIT_ROLE_FIXTURES
python tests/cli.py
python tests/antitamper_checkpoints.py
python tests/crash_fallback.py
python tests/lf_migration.py
python tests/macro_protection.py
```

Runtime integration tests use bundled Luau runtimes. Sidecars are unsigned build
inventories and artifact digests, not publisher signatures or server authorization.

<a id="macros"></a>

<a id="macros--macro-reference"></a>
## Macro reference

Stylit recognizes these constructs while compiling your source. They are not
ordinary Luau library functions. Build commands and every CLI option are in
[the usage guide](#usage).

<a id="macros--quick-reference"></a>
### Quick reference

| Macro | Input | Result / behavior |
| --- | --- | --- |
| `LF_ENCSTR("text")` | One string literal | Returns its original bytes through the protected constant path. |
| `LF_ENCNUM(123)` | One numeric literal | Returns the original number through the protected constant path. |
| `LF_RUNTIME_CHECK(function() ... end)` | One zero-argument function literal | Registers a custom startup check; it must return `true`. |
| `LF_PAYLOAD_LOADER(function() ... end)` | One zero-argument function literal | Registers the single external-payload receiver. |
| `LF_ENCFUNC(function(...) ... end, key, runtimeKey)` | Function literal, unique 64-hex string literal, runtime expression | Returns the function when the keys compare equal; otherwise `nil`. |
| `LF_NO_VIRTUALIZE(function(...) ... end)` | One function literal | Emits an explicit native function instead of virtualizing its body. |
| `LF_NOVM_VIRTUALIZE(function(...) ... end)` | One function literal | Emits an obfuscated native body inside VM source, with uncached protected constant readers in the payload. |
| `LF_PROTECT_VIRTUALIZE(function(...) ... end)` | One function literal | Compiles the function and nested children into protected layered VM mode with uncached constants. |
| `LF_JIT(function(...) ... end)` | One function literal | Compatibility passthrough; the function remains virtualized. |
| `LF_JIT_MAX(function(...) ... end)` | One function literal | Same compatibility behavior as `LF_JIT`. |
| `LF_NO_UPVALUES(function(...) ... end)` | One function literal | Compatibility passthrough; does not enforce an upvalue restriction. |
| `LF_CRASH()` | No arguments | Executes the configured `fallback.luau` response. |
| `LF_LINE` | Value, without parentheses | Source line number at that occurrence. |
| `LF_OBFUSCATED` | Value, without parentheses | Compiles to `true`; direct `if` forms have special handling described below. |

Aliases: `LF_STRENC` = `LF_ENCSTR`, `LF_NUMENC` = `LF_ENCNUM`, and
`LF_FUNCENC` = `LF_ENCFUNC`. Only the `LF_` prefix is recognized as macros.
The payload receiver is named `LF_PAYLOAD_LOADER`; `LF_PPAYLOAD` remains an alias.
`LF_ANTI_TEMPER` was renamed to `LF_RUNTIME_CHECK` and reports a migration error.
Legacy prefixes are ordinary application identifiers, without macro behavior.
Source strings and field names are not rewritten.

<a id="macros--lf_encstr"></a>
### LF_ENCSTR

```lua
local message = LF_ENCSTR("Hello, world!")
local binary = LF_ENCSTR("\000\255\128")
local multiline = LF_ENCSTR([[first line
second line]])

assert(message == "Hello, world!")
assert(#binary == 3)
```

The argument must be a string literal. Parenthesized literals are accepted.
Variables, concatenations and function calls are rejected, even if they would
produce a string at runtime:

```lua
-- Invalid examples; do not include in a successful build.
local text = "hello"
local a = LF_ENCSTR(text)
local b = LF_ENCSTR("hel" .. "lo")
local c = LF_ENCSTR(123)
```

The macro adds a full **10-round FIPS-197 AES-128-CTR** layer (with a dynamically
synthesized GF(2^8) S-Box and zero static AES table signatures) plus a full 32-round,
domain-separated XTEA-CTR layer on top of the ordinary encrypted record and VM1-keyed
S-Box. VM3 strings retain their masked-hex path: VM2 decrypts to hex via scattered
`old = old .. new` concatenation across 4-table pools and VM3 converts the hex to the
original bytes without `table.concat`. Decoded macro strings are never cached.

<a id="macros--lf_protect_virtualize"></a>
### LF_PROTECT_VIRTUALIZE

```lua
local critical = LF_PROTECT_VIRTUALIZE(function(a, b, ...)
    local extra = { ... }
    return a * b + #extra, "auto-aes128-string"
end)
```

Syntactically identical to `LF_NO_VIRTUALIZE`, `LF_PROTECT_VIRTUALIZE` wraps a
function literal and forces protected layered VM execution for that prototype
and all nested functions inside it. Normal sibling functions retain their fast
path; protected execution remains substantially more expensive:

- Extra AST branch inversion and two rounds of opaque predicates (even under `--preset fast`).
- Automatic upgrade of non-global string literals to FIPS-197 AES-128-CTR (`EncStr`) and
  numeric literals to uncached double-encrypted `EncNum`.
- Every constant read decrypts again, including repeated numbers, booleans and strings.
  Protected functions skip reusable value, pad-reader, access-key and cipher-mask caches.
  Decoder temporaries are dropped after delivery; dead scalar registers are cleared
  at instruction checkpoints. Live, captured, assigned and returned values remain
  available as required by the program. This releases references, not a guarantee
  of physical memory erasure.
- Seeded shuffling of bounded basic blocks with bait/decoy islands, preserving
  straight-line groups for program-specific compound handlers. Optional integer
  and string-chunk expansion avoids repeated protected loop sites. Original loop
  conditions and inserted live guards remain executable.
- Encrypted per-prototype `hardened_layer` flag inside VM3's K3 payload (`CodeMeta[25]`).
- Per-instruction Layer-2 cryptographic routing sub-VM (`debug.info` caller check, live
  `OPC` word check, 7 live phases with 5 decoy states, rolling encoded-state
  pads and transition seals, 32-round XTEA state evolution, and polymorphic
  collector-table morphing). All XTEA rounds still execute; their root-key sums
  are prepared once in a private immutable 64-word schedule. The router rejects
  unexpected constant-cache tables and instruction snapshots absent from its
  private identity registry, including copied frozen records.
- Format 14 adds a build-specific triangular operand transform bound to the
  opcode and prototype. It is restored once during block unlock, so warm reads
  retain their existing cost. This reversible representation is not another cipher.

Using `LF_PROTECT_VIRTUALIZE` inside `LF_NO_VIRTUALIZE` is rejected at compile time.

<a id="macros--lf_novm_virtualize"></a>
### LF_NOVM_VIRTUALIZE

```lua
local calculate = LF_NOVM_VIRTUALIZE(function(value)
    local message = "kept in the encrypted payload"
    return value + 17, message
end)

local result, message = calculate(5)
assert(result == 22)
```

The function executes as native Luau embedded in the VM's generated source.
Its local names are shortened and randomized; conditional branches are inverted
where their behavior can be preserved. Its application instructions are omitted
from serialized bytecode. Only capture descriptors and an import/write manifest
remain there for the native bridge.

String, numeric, boolean and nil literals are replaced with reads from protected
VM functions. String/number readers use the explicit encryption-macro recipes;
all readers use protected uncached execution. Named fields, table keys, method
names and function-declaration fields also use payload readers. The native
constant table holds reader functions, not decrypted values. Generated indices
and other compiler metadata remain ordinary source numbers.

Captured application locals, nested native closures, recursion, varargs and nil
return slots retain their semantics. Dynamic method lookup happens before its
arguments and evaluates its receiver once; binding it adds a small native closure.
Free globals use the existing real-environment mediation and environment traps.

This is source obfuscation, not the same protection as `LF_PROTECT_VIRTUALIZE`.
A reader can inspect the native function body. Native instructions do not pass
through the VM's per-instruction router or scalar-expiry checkpoints; native
locals and returned values retain normal Luau lifetimes. Constants are decrypted
without a plaintext cache, but a runtime owner can still observe values in use.
Repeated literal reads can be expensive even when the surrounding loop is native.

Nested ordinary functions inherit native execution. Nested `LF_NO_VIRTUALIZE`,
`LF_NOVM_VIRTUALIZE` and compatibility JIT wrappers are redundant and accepted.
Nested `LF_PROTECT_VIRTUALIZE` and `LF_ENCFUNC` are rejected; create those functions
in an enclosing virtualized scope and capture them instead.

`--native-exemptions deny-user` / `--sensitive` reject this macro as a native
exemption. `--virtualize-user-exemptions` replaces it with
`LF_PROTECT_VIRTUALIZE`, so the whole function becomes virtualized. The build
inventory reports its actual mode and explicitly marks its source as visible.

<a id="macros--lf_encnum"></a>
### LF_ENCNUM

```lua
local integer = LF_ENCNUM(123)
local fraction = LF_ENCNUM(-42.5)
local large = LF_ENCNUM(1e100)
local negativeZero = LF_ENCNUM(-0.0)

assert(integer == 123)
assert(fraction == -42.5)
assert(1 / negativeZero < 0)
```

The argument must be a numeric literal. Parentheses and unary minus are accepted;
expressions such as `1 + 2`, variables and strings such as `"123"` are rejected.
The result is a number, not a decimal string. Its floating-point representation,
including the sign of zero, is preserved.

The macro adds a domain-separated full XTEA-CTR layer. VM3 retains its existing
SPECK64/128 outer numeric record cipher. Explicit macro numbers bypass decoded
value caches; ordinary number/boolean constants retain their normal caching.

These extra layers also apply to protected constants in the boot VM. Encryption
adds obfuscation; a host controlling execution can still observe values in use.

<a id="macros--lf_runtime_check"></a>
### LF_RUNTIME_CHECK

```lua
LF_RUNTIME_CHECK(function()
    return type(bit32.bxor) == "function"
end)

LF_RUNTIME_CHECK(function()
    local expected = LF_ENCNUM(3)
    return bit32.bxor(1, 2) == expected
end)

print("Application starts after successful checks")
```

Multiple declarations are allowed. They execute in declaration order at the exact
`--[[CUSTOM_ANTI_TAMPER]]` marker in the selected supplied anti-tamper template.
Each callback must return boolean `true`. A false/nil result or an error invokes
the configured failure callback and prevents startup key release. Custom successes
participate in the VM1 witness checks.

Rules for startup declarations:

- Write each declaration as a standalone top-level statement, not inside an
  assignment, function, loop or conditional.
- Pass a function literal with no parameters and no varargs.
- Application locals cannot be captured: these callbacks run before the application.
  Existing host globals are available, and locals declared inside the callback work.
- Globals in a callback do not accidentally capture same-named locals from the
  supplied anti-tamper file.
- `--no-antitamper` disables the built-in checks but still runs explicit custom checks.

```lua
-- Invalid: token belongs to the application, which has not started yet.
local token = "application-local"
LF_RUNTIME_CHECK(function()
    return token ~= nil
end)
```

The target templates are `src/antitampers/base.luau` and
`src/antitampers/roblox.luau`. A template must contain exactly one custom marker
when custom checks are registered. The compiler injects into the compiled copy;
it does not rewrite the template file.

The configured rejection behavior comes from `src/antitampers/fallback.luau`.
The current supplied fallback includes an infinite loop, so use bounded runtime
processes when deliberately testing rejection.

<a id="macros--lf_payload_loader"></a>
### LF_PAYLOAD_LOADER

```lua
LF_RUNTIME_CHECK(function()
    return type(bit32.bxor) == "function"
end)

LF_PAYLOAD_LOADER(function()
    -- Host-provided example API: authenticate, fetch, and return the raw body.
    return RECEIVE_AUTHORIZED_PAYLOAD()
end)

print(LF_ENCSTR("Authenticated application started"))
```

`RECEIVE_AUTHORIZED_PAYLOAD` above is an example host global, not a built-in Stylit
function. Supply it in the host environment or replace the callback body with
your own authentication/fetch code. A local function declared in the application
cannot be captured by this callback.

Exactly one receiver is allowed. The same top-level, zero-argument and capture
rules as `LF_RUNTIME_CHECK` apply. After the checks succeed, the receiver runs once
in VM1 using the normal main VM backend: custom encrypted bytecode, ordinary
constant caching/lifetimes, and scoped environment protection. The receiver and
its nested functions are not automatically marked `LF_PROTECT_VIRTUALIZE`, so
custom AES code can retain its own key schedules and use normal VM caching.
Explicit `LF_ENCSTR`/`LF_ENCNUM` calls retain their uncached behavior. An explicit
`LF_PROTECT_VIRTUALIZE` function inside the receiver still enables the stronger
mode for that function and its children. The receiver can yield and must return
a string. Check-stage and application keys remain separate, with one outer constructor.

Build the included [example.macros.luau](example.macros.luau):

```powershell
.\target\release\stylit.exe obfuscate example.macros.luau -o client.luau -t roblox -p hardened
```

This produces:

| File | Purpose |
| --- | --- |
| `client.luau` | Client interpreter, checks and receiver; VM3 application transport is external. |
| `client.luau.payload` | Encrypted application payload to host on your server. |
| `client.luau.security.json` | Build inventory, custom-check count and server-payload hash. |

Use `--payload-output server.payload` to choose the payload filename. Return the
file's exact raw contents from the receiver. Do not add a newline or wrap the
contents in JSON, Lua source or a `return` statement. The `.payload` file is data
for the matching client, not a standalone Luau script.

The receiver rejects non-strings, empty results and errors. The client checks
the expected transport length, keyed container MAC and package/build structure
before running the application. Encoded payloads have a 64 MiB limit. Deploy
each production client with its matching sidecar because production builds use
fresh keys, even when `--seed` stays the same.

The callback and your server implement authorization. Stylit does not deploy a
server, add an HTTP API or create a whitelist policy. The build report is not a
publisher signature or an authorization token.

<a id="macros--lf_encfunc"></a>
### LF_ENCFUNC

```lua
local runtimeKey =
    "00112233445566778899aabbccddeeff0" ..
    "123456789abcdef0f1e2d3c4b5a6978"

local protected = LF_ENCFUNC(function(value)
    return value + 10
end, "00112233445566778899aabbccddeeff0123456789abcdef0f1e2d3c4b5a6978", runtimeKey)

assert(protected ~= nil)
assert(protected(5) == 15)
```

The second argument must contain exactly 64 hexadecimal characters. That full
key literal must occur only once in the program; using the same full literal as
the runtime argument also fails uniqueness validation. The example assembles
the runtime value from fragments only to demonstrate the interface.

The current implementation is a runtime equality gate: a matching value returns
the function and any other value returns `nil`. The macro does not add an isolated
function cipher or server authentication mechanism. The function otherwise uses
the normal virtualization path.

<a id="macros--lf_no_virtualize"></a>
### LF_NO_VIRTUALIZE

```lua
local offset = 5
local fast = LF_NO_VIRTUALIZE(function(value)
    return value + offset
end)

assert(fast(7) == 12)
```

The function is emitted as native Luau. Captured application locals remain linked
to the VM's capture cells, so reads and writes retain their normal behavior.
The function body is exposed outside the encrypted application payload and is
recorded as a native exemption in the build report. Nested `LF_NO_VIRTUALIZE`
macros inside a native pack are unsupported.

Explicit value-encryption macros inside native functions use virtualized thunks:

```lua
local readSecret = LF_NO_VIRTUALIZE(function()
    return LF_ENCSTR("protected literal"), LF_ENCNUM(123.25)
end)
```

The surrounding function stays native; these protected literals do not become
plaintext native constants. `--virtualize-user-exemptions` overrides user native
exemptions, including ones inside startup callbacks. `--sensitive` or
`--native-exemptions deny-user` rejects remaining user exemptions. Supplied
anti-tamper exemptions are retained.

<a id="macros--compatibility-function-macros"></a>
### Compatibility function macros

```lua
local a = LF_JIT(function(x) return x + 1 end)
local b = LF_JIT_MAX(function(x) return x * 2 end)
local c = LF_NO_UPVALUES(function() return 3 end)

assert(a(2) == 3 and b(2) == 4 and c() == 3)
```

Each accepts one function literal and returns that function through the normal
virtualized path. These names do not enable a native JIT compiler, add a stronger
optimization tier, or enforce the absence of upvalues in the current implementation.

<a id="macros--lf_crash"></a>
### LF_CRASH

```lua
LF_CRASH()
```

No arguments are accepted. This calls the response compiled from
`src/antitampers/fallback.luau`, including inside native and source-native macros.
The current fallback loops indefinitely; `pcall` does not turn that loop into a
catchable error. Test it only in a bounded runtime process. Rebuild the compiler
after editing the fallback file.

<a id="macros--lf_line-and-lf_obfuscated"></a>
### LF_LINE and LF_OBFUSCATED

```lua
local sourceLine = LF_LINE
local compiled = LF_OBFUSCATED
assert(compiled == true)
print(sourceLine)
```

Use these as values, not calls. `LF_LINE` is the original token's source line,
not the line number in the emitted file.

The current parser gives exact direct guards special meaning:

| Source form | Compile-time behavior |
| --- | --- |
| `if LF_OBFUSCATED then ... end` | Omits the entire statement, including any `elseif`/`else` branches. |
| `if not LF_OBFUSCATED then ... end` | Omits the first, native-only arm; retains any following arms/else. |
| Other expression uses of `LF_OBFUSCATED` | Substitute `true`. |

Do not put application work that must execute inside the exact positive direct
guard. To branch on the compiled value normally, assign it to a local first:

```lua
local compiled = LF_OBFUSCATED
if compiled then
    print("This runs in the compiled application")
end
```

<a id="macros--anti-tamper-template-markers"></a>
### Anti-tamper template markers

These belong to the supplied templates, not the public application macro API:

| Marker / placeholder | Meaning |
| --- | --- |
| `--[[CUSTOM_ANTI_TAMPER]]` | Insertion point for registered custom callbacks. |
| `LF_ANTI_TAMPER_CHECKPOINT()` | Successful-check witness call; keep it on the actual success path. It expands at compile time, without a runtime function call. |
| `LF_RUNTIME_CHECK_FLAG` / `LF_ANTI_TAMPER_FLAG` | Template failure callback placeholder. |
| `LF_ANTI_TAMPER_KEY` | Template success-return placeholder, replaced by the numeric VM1 key return. |

Declare `local LF_ANTI_TAMPER_CHECKPOINT` exactly once at the top level, without
an initializer. Checkpoints must be standalone calls with no arguments. Keep the
template's final `return LF_ANTI_TAMPER_KEY` and its single failure placeholder
declaration when editing your supplied checks.

```lua
local LF_ANTI_TAMPER_FLAG;
local LF_ANTI_TAMPER_CHECKPOINT;
if type(print) ~= "function" then
    LF_ANTI_TAMPER_FLAG();
    return;
end;
LF_ANTI_TAMPER_CHECKPOINT();
--[[CUSTOM_ANTI_TAMPER]]
return LF_ANTI_TAMPER_KEY;
```


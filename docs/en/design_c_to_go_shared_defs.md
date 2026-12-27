# Design for generating Go plugin definitions from shared C headers

Status: stages 1 to 5 are implemented.
The stage 6 check with a real Cilium Datapath Plugin is also done, within this scope: an x86_64 host, the observer implementation `DPP_MODE=6`, VXLAN over IPv4/UDP, and the skb hook (Cilium v1.20.3; details in section 11.2).
Last rechecked: 2026-10-21.
The survey of prerequisites and the comparison of approaches below record the state of main 7b16bbc before implementation.
`cmd/packetdefs-gen`, the manifest, the guest output, the migration of Go VXLAN and the dedicated CI are now implemented; the results are at the end.
In addition to the implementation record of stages 1 to 5, the results of the stage 6 check were added in section 11.2.
This design document was committed in 6c92c5f before implementation, and the implementation and test records were appended at the end.

## 1. Goal and scope of sharing

Taking the shared C header as the source of truth, generate the types, integer constants, field positions and byte conversion code that Wasm plugins written in Go use.
This reduces the places where the generating side and the observing side each write header lengths and offsets on their own, and lets CI detect changes in the definitions.
The first targets are `plugins/vxlan.c/vxlan_shared.h` and `plugins/vxlan.go`.

A shared definition consists of the C types plus a convention that states which types are treated as packet data on the wire and which numeric fields are stored in network byte order.
A C type equivalent to `uint16`, or a BTF integer type, does not by itself tell the byte order on the wire or what a field means.
So the part for which C is the source of truth is kept separate from the semantic settings given to the generator.

| Information | Source of truth |
|---|---|
| Field names, order, widths, array lengths, struct sizes | The C header compiled for the given target |
| Integer constants such as port numbers, flags and fixed lengths | The C header. Macro expressions are also evaluated by the C compiler |
| What to generate, Go names, wire type or internal key type, integer storage order | The generation manifest, mapped to the semantic conventions of the C side |
| Getting and setting the VNI, input validation, checksums, flow selection | The C or Go implementation. Type generation alone does not share these |

The JSON contract between packet generation plugins and the host stays in use.
No ABI is added that passes shared types directly from Wasm linear memory to the Go host or BPF maps.

## 2. Prerequisites checked before implementation

### 2.1 Code reviewed

| Target | What was checked |
|---|---|
| [Shared C header](../../plugins/vxlan.c/vxlan_shared.h) | typedefs of built-in integer types, `#define`, `vxlan_hdr`, `vx_inner_key`, four inline functions |
| [C plugin](../../plugins/vxlan.c/main.c), [Makefile](../../plugins/vxlan.c/Makefile), [README](../../plugins/vxlan.c/README.md) | wasm32 build without libc and WASI, direct JSON input and output, VXLAN assembly |
| [Go plugin](../../plugins/vxlan.go/main.go), [config](../../plugins/vxlan.go/config.go), [builder](../../plugins/vxlan.go/builder/builder.go) | goshim, Variable template, its own VXLAN definitions, VNI diffs, VLAN, IMIX |
| [guest SDK](../../pkg/guest/surface.go), [goshim](../../pkg/guest/goshim/goshim.go) | JSON types, requests and responses through host imports in the Go version |
| [plugin manager](../../pkg/plugin/manager.go), [Go adapter](../../pkg/plugin/goshim.go) | the branch taken when the language is `go`, the buffer ABI for other languages, looking up exports |
| [Existing type generation settings](../../pkg/coreelf/elf.go), [generated types](../../pkg/coreelf/bpf_bpfel.go) | bpf2go, BTF-derived types, eBPF loader, embedded objects |
| [Root go.mod](../../go.mod), [guest go.mod](../../pkg/guest/go.mod), [VXLAN go.mod](../../plugins/vxlan.go/go.mod) | module boundaries, Go versions, the cilium/ebpf replace |
| [Root Makefile](../../Makefile), [Dockerfile.bpf](../../Dockerfile.bpf) | Go/TinyGo builds and BPF regeneration through Docker |
| [BPF generation CI](../../.github/workflows/bpf_generate.yaml), [test CI](../../.github/workflows/test.yaml) | automatic commit after regeneration, tests of the root module, plugin builds |
| [Go integration test](../../pkg/plugin/vxlan_integration_test.go), [C integration test](../../pkg/plugin/vxlanc_integration_test.go), [builder test](../../plugins/vxlan.go/builder/builder_test.go) | current test coverage, and the skip when the Wasm artifacts are missing |

Library behavior was also checked in the local module cache of `github.com/takehaya/ebpf` at revision `684226f5963b`, the replace target in the root `go.mod`.
The files checked were `cmd/bpf2go/main.go`, `cmd/bpf2go/gen/output.tpl`, `btf/format.go` and `btf/types.go`.
Public documentation alone is not taken to mean that the latest API also exists in the current dependency.

### 2.2 Differences from the background, and notes

The C plugin in question already existed when implementation started.
The working branch was `feat/c-to-go-defs` at the time, and HEAD at the start matched 7b16bbc on `origin/main`.
This section records the implementation before the migration; the current builder uses the generated codec and constants.

- Go, TinyGo and C use the same JSON types, but pass them differently.
  The Go version exchanges requests and responses through host imports via `pkg/guest/goshim`, and effectively does not use the four arguments of the export.
  The C and TinyGo versions use the input pointer, input length, output pointer and output capacity, and return the JSON length as the return value.
  The manager also looks up and checks `malloc/free`.
- The C version is built with `--target=wasm32 -nostdlib -ffreestanding`.
  Unlike the Go version's `GOOS=wasip1 GOARCH=wasm`, the C version itself does not need WASI.
  The existing TinyGo sample has `import "C"`, but this does not mean cgo works with wasip1 in standard Go.
- The shared header does not use `memcpy`; `vx_load16/vx_load32` return big-endian numbers using byte reads and shifts.
  The C `main.c` has its own `memcpy/memset`, so the constraints of the header must be kept apart from those of the plugin as a whole.
  The problem of Cilium replacing these is described in the [C version README](../../plugins/vxlan.c/README.md), but this survey did not recheck the external Datapath Plugin's source or the load failure (checked later in stage 6, section 11.2).
- `vxlan_hdr` has `flags`, a reserved area, a 3-byte VNI and a trailing reserved area.
  There is no `packed` attribute and no C bitfield, and all members are 1-byte types, so the size expected from the source is 8 bytes with alignment 1.
  These values are not measured in a build; they are expectations to be checked during implementation.
- `vx_inner_key` is an internal key with two IPv4 addresses, two ports and a 32-bit VNI; it is not a header that appears in packets as is.
  The size expected from the source is 16 bytes, and the fields start at offsets 0, 4, 8, 10 and 12 bytes in order.
  The comment says network byte order, while `vxlan_vni` and `vx_load*` build and return numbers.
  The C plugin has no code that builds this key, so this survey did not confirm the storage order on the external observing side (checked later in stage 6, section 11.2).
- The Go builder writes the 8-byte VXLAN header by hand, and defines port 4789, flag `0x08` and VNI position 4 separately.
  The VNI sweep in `main.go` updates 4 bytes starting from the reserved byte before the VNI, because 3-byte writes cannot be used with Diff.
- Both the C and Go versions return a Variable template, but their settings and features differ.
  The C version centers on a fixed outer header and an inner port range; the Go version handles VLAN, IMIX, inner IP, outer port, L2-only and more.
- The root module specifies Go 1.25.5, and guest and the Go VXLAN version specify Go 1.25.2.
  The root's cilium/ebpf is nominally v0.19.0 but is replaced by a fork.
  guest is a separate module, so `go test ./...` at the root alone does not cover the tests in guest or in the plugins.
- The existing `go:generate` does not pass `-type`, and generates the types used by maps and so on with bpf2go's default behavior.
  The generated Go includes `structs.HostLayout` and explicit padding, but the same file also holds the eBPF import and the loader.
- The root Makefile has build rules for the C plugin.
  They skip when clang or wasm-ld is missing, so the check CI verifies that the C artifacts exist.

## 3. Comparison of approaches

### 3.1 What can be shared

BTF carries type and layout information; it is not a format from which preprocessor definitions or function implementations in the source can be restored.
Struct sizes, member bit offsets, enum values, function type information and so on must be handled as distinct things.
For the format itself, see the [Linux BTF specification](https://docs.kernel.org/bpf/btf.html).

| Approach | Struct layout | enum | `#define` | Bitfields | Functions |
|---|---|---|---|---|---|
| bpf2go `-type` | Generates Go declarations from the types left in BTF. Suits plain integers and arrays. Reproducing a packed layout in Go memory needs a separate guarantee | Can generate a type and constants from a given enum | Not in BTF, so not directly. Needs a bridge such as an enum | The formatter in the current dependency treats the area as padding and generates no named access | Does not convert implementations to Go. A generated loader does not make C functions callable from Go |
| Dedicated generator from BTF | Can generate Go types, metadata and codecs from sizes and offsets. The output format can be chosen | Can generate from the value, width and sign | Needs a bridge such as an enum | Bit positions and widths are available. getter/setter need a custom implementation | Even if the signature is available, the function body cannot be converted |
| `cgo -godefs` on the host | Converts types the C compiler knows into Go declarations. Limited to the target ABI and to layouts Go can express | Can generate values referenced from Go | Can get some results evaluated on the C side. It does not port arbitrary macros automatically | Fields Go cannot express are omitted or become padding | Function bodies cannot be shared |
| clang AST and layout API | Can get C attributes, record sizes, offsets and alignment | Can evaluate constant expressions with C semantics | Needs preprocessor collection combined with constant expression evaluation. The plain AST does not give every macro | Can take widths and positions from the AST and design a custom conversion | Can read the AST of bodies, but a correct Go converter would be a separate large project |
| Generation from DWARF | Can extract from debug type information even for non-BPF clang targets | Can get values left in the debug information | Not in ordinary type information; needs a separate path | Custom implementation that absorbs representation differences | Does not share bodies |
| TinyGo C interop, or compiling the C to Wasm as is | Uses the C compiler's types and functions | Used as C | Used as C | Usable as C but depends on the target ABI | With a toolchain that supports it, the same C implementation can be used |

With any type generation approach, type information alone cannot decide ownership of pointed-to data, variable-length data, which union member applies, or what a field means.
Parsing the header with simple regular expressions is ruled out because it cannot handle typedefs, conditional compilation, attributes and constant expressions with the same meaning as C.
Generating both C and Go from another IDL is also possible, but it would change this work's condition that the existing C header is the source of truth, so it remains only a candidate for future comparison.

### 3.2 Using bpf2go `-type`

A minimal check creates a dedicated C translation unit that includes the shared header and passes `-type vxlan_hdr -type vx_inner_key`.
`-type` selects a name that already exists in BTF; it does not make the compiler keep an unused type that was only included.
So the unit defines, for example, variables with external linkage of those types, and the check verifies that the target types exist in the BTF after compilation.
The option to add named types is also described in the [bpf2go documentation](https://pkg.go.dev/github.com/cilium/ebpf/cmd/bpf2go#section-readme).

However, the current dependency has no option that outputs only the types.
`-no-global-types` stops the automatic selection of types from maps and so on; it does not remove the loader or the embedded ELF.
Extracting the type declarations from the output with the Go AST into a separate file is possible, but then enum constants, imports, padding and per-target build tags have to be handled too.
Given the dedicated processing needed in the end, producing limited output directly from BTF makes the responsibilities clearer.

Importing the existing `pkg/coreelf` from guest is not adopted.
Just using the types would bring the eBPF loader and host dependencies into guest.
That the generated `bpf_bpfel.go` includes a `wasm` build tag is not, by itself, taken as evidence of Wasm compatibility.

### 3.3 Processing the C header directly

cgo is not available in a standard Go wasip1 build, but running `cgo -godefs` in a host environment used only for generation and committing pure Go output is a candidate.
Using cgo at generation time is a different thing from the distributed Wasm needing cgo.
However, declarations generated from the host ABI would have to be checked against wasm32 and BPF, and the codec and the choice of constants would still need designing.
For `-godefs` and how C fields that Go cannot express are handled, see the [official cgo documentation](https://pkg.go.dev/cmd/cgo).

Using clang directly is a strong option if more macros and attributes need handling.
The design would use the AST structure and expressions plus the layout and preprocessor APIs.
For using clang, see the [official introduction to the Clang AST](https://clang.llvm.org/docs/IntroductionToTheClangAST.html).
Reading the AST JSON or layout dump from the CLI avoids a run-time dependency on libclang, but version differences in the output format must then be managed by pinning and tests.

## 4. Recommended design

The recommended approach compiles the shared header with clang into an ELF with BTF, and generates pure Go types and codecs with a small dedicated generator that uses `cilium/ebpf/btf`.
Rather than building a converter for C in general from the start, it is limited to fixed-width integers, fixed-length arrays, named flat structs, and integer enums used to bridge constants.
The existing bpf2go is used to check early that extraction works and for comparison, and the format of the final output for guest does not depend on it.

The reasons for this choice are as follows.

1. The BTF reading library the project already uses can be used at generation time only.
2. Code that uses only the standard library can be shipped to guests, and it can be tested with both Go and TinyGo.
3. Bytes can be read and written at the C field offsets, whether or not the struct is packed.
4. Wire types and internal key types are kept apart, which prevents serializing by mistake a type whose byte order is not specified.
5. Instead of silently dropping unsupported types, generation can fail and show the path of the offending field.

Generation proceeds as follows.

```text
Shared C header + manifest that names the targets and the storage order
  → the generator creates a temporary C translation unit
  → clang -target bpfel -g -O2 -c ...
  → read .BTF in the ELF with btf.LoadSpec
  → check the target types and constants, normalize sizes and offsets
  → generate pure Go types, constants, codec and layout record
  → check the C layout for bpfeb and wasm32 as well
```

Code that uses `btf.LoadSpec` and `Spec.TypeByName` only reads the ELF and does not need to load anything into the kernel.
The API is summarized in the [btf package](https://pkg.go.dev/github.com/cilium/ebpf/btf) documentation.
The generator runs as a host command, and this dependency is not added to the guest module.

`btf.GoFormatter` in the current dependency can generate enum constants and padding, but it drops bitfields and represents a union by its first member.
Calling it as is would not meet this plan's input validation and codec contract.
The dedicated generator checks the BTF members first, then outputs limited Go declarations and codecs.

## 5. Output and input conventions

### 5.1 Go types and C layout

On the Go side, the types are value types for working with fields, and the C memory layout is generated as separate constants.
The public API has the following form.

```go
// Code generated by packetdefs-gen; DO NOT EDIT.
package vxlan

type Header struct {
    Flags uint8
    Rsvd0 [3]uint8
    VNI   [3]uint8
    Rsvd1 uint8
}

type InnerKey struct {
    Saddr uint32
    Daddr uint32
    Sport uint16
    Dport uint16
    VNI   uint32
}

const (
    HeaderSize      = 8
    HeaderVNIOffset = 4
    HeaderVNISize   = 3
    UDPPort         = 4789
    FlagVNI         = 0x08
)

func (h Header) MarshalTo(dst []byte) error
func (h *Header) UnmarshalFrom(src []byte) error
```

The numbers in this example are the output expected from the current header, not values typed in by hand.
The C size and field offsets are generated for `InnerKey` too, but the first version has no conversion methods.
Stage 6 confirmed that the external observing side stores the key in the byte order of the host running BPF, but this change still adds no codec and no API for passing it directly as a map key.

Agreement of Go's `unsafe.Sizeof` and `unsafe.Offsetof` with C is not part of the public contract of the value types.
Adding `structs.HostLayout` does not guarantee that an arbitrary packed struct can be reproduced in Go memory.
So there are no unsafe casts from bytes to structs, and no code that sends a struct's whole memory.

### 5.2 Endianness and the meaning of integers

Multi-byte integers in wire types are held as ordinary integer values in Go, and the codec reads and writes them with `encoding/binary.BigEndian`.
`[N]uint8` fields are copied as is.
The VNI stays `[3]uint8` to match the current C type, so the generic codec only lays out those 3 bytes.

Go helper functions such as `NewHeader(vni)` and `VNIValue()` are small hand-written implementations in the first version.
They use the generated flags, array lengths and maximum values, and are checked against `vxlan_set_vni/vxlan_vni` over the same range of valid values.
The C setter drops the high bits of large values, whereas the existing Go plugin rejects out-of-range values.
Go input validation stays, and nothing claims that generation made the functions' behavior match as well.

The little-endian of the `bpfel` target used for generation is the representation of ELF and C integer objects, and is kept apart from network byte order on the wire.
Header positions and constants are checked to match with `bpfeb` as well, and the Go codec does not depend on the host byte order.
A typedef such as `__be16` is not grounds for automatic big-endian conversion unless the generator explicitly assigns it that meaning.

`vx_inner_key` is not registered as a wire type.
At first the observing side's assignment code and storage order were unconfirmed; stage 6 confirmed that it stores the return values of the read functions as is, in the byte order of the host running BPF (section 11.2).
If a codec is added in the future, it will be designed separately from the packet codec, as one that handles the storage format of the target BPF map.
When applying this to another observer implementation, check its assignment code too, and verify with values whose reversed order can be told apart, such as IPv4 address `192.0.2.1` and VNI `0x010203`.

### 5.3 packed, padding and alignment

The initial generator is designed so that a packed struct without bitfields can also be a codec input, as long as BTF has its size and byte-aligned offsets.
For example, when a `uint32` comes right after a `uint8` at offset 1, the Go field is not placed at that address; the codec handles `dst[1:5]`.
However, packed support in the first public version depends on passing a fixture with this unaligned layout.

BTF is not used as a general source of the explicit `packed` attribute or of `alignof`; the codec is based on the sizes and positions it provides.
C alignment is recorded by bridging `__alignof__` to an integer enum in the temporary translation unit.
The layout record keeps the C size and alignment, and the offset and width of each field.

If implicit C padding occurs in a wire type, the initial version fails generation and asks for the header to be fixed to declare the reserved bytes explicitly.
A reserved field on the wire and padding that the C compiler inserts are different things.
Reserved fields are copied as ordinary fields, and the generic codec does not overwrite them with 0 on its own.
In normal VXLAN generation, the helper constructor initializes reserved fields to 0.
Padding in internal key types is kept in the layout record, and if a storage codec is made in the future, a convention will be set to initialize the whole key to 0.

### 5.4 Marshal and Unmarshal

`MarshalTo` and `UnmarshalFrom` are generated for fixed-length wire types.
The initial version centers on an API that uses space the caller provides and does not allocate new buffers inside the methods.

- If the length is less than the type size, return an error and leave the destination and the receiver unchanged.
- If the length is enough, handle only the first type-size bytes and leave the following payload unchanged.
- Check the range before copying, and read and write multi-byte integers in the specified order.
- Unmarshal copies values and does not keep the source buffer.
- Keep structural reading separate from protocol-level validity checks of flags and reserved values.

Support for `MarshalBinary/UnmarshalBinary` will be added when an actual caller needs it.
An implementation that only processes the whole struct with `encoding/binary.Write` is not adopted, because it does not automatically reflect C padding or packed positions.

### 5.5 Constants and macros

All integer constants in the current `vxlan_shared.h` are `#define`s, which do not survive into BTF as they are.
The existing types and macros stay, and the integer constants listed in the manifest are bridged to an enum in a temporary C translation unit.
Adding `VX_VNI_MAX` to remove the duplicated VNI maximum follows section 7.1.
For example, the generator creates declarations like these.

```c
#include "plugins/vxlan.c/vxlan_shared.h"

enum xdperf_vx_constants {
    XD_VX_PORT = VXLAN_UDP_PORT,
    XD_VX_FLAG = VXLAN_FLAG_VNI,
    XD_VX_OUTER_LEN = VX_OUTER_LEN,
};

struct vxlan_hdr xdperf_keep_header;
struct vx_inner_key xdperf_keep_key;
enum xdperf_vx_constants xdperf_keep_constants;
```

Values and expressions are not copied to the Go side; the C compiler evaluates them.
Even for expression macros such as `VX_OUTER_LEN`, the evaluated result can be shared.
The actual translation unit also keeps the bridging enums for the other length constants and the alignments, and checks that they survive into BTF.
If a type or enum is missing, the run is not treated as a success.

In the long run, a candidate convention is to put integer constants that the preprocessor does not use into a named enum in the shared header.
However, simply replacing macros that external users reference in `#if` or `#ifdef` with an enum would break compatibility.
Until external use has been checked, the existing macros stay and bridging in the temporary translation unit is used.

In the initial version, bridged constants are limited to the 32-bit signed integer range that VXLAN needs.
Large unsigned values and 64-bit values will be added after confirming enum/BTF support that preserves the width and sign of the value.
Values of expression macros are checked including their sign and conversions, and out-of-range values are not truncated into the output.
Strings, function-like macros, pointer values and macros that take types as arguments are out of scope initially.

On the Go side, constants used for sizes and offsets are untyped integers by default.
When a named enum is exposed, a Go integer type matching the C width and sign is generated along with its constants.
Collisions after conversion to Go names, reserved words, and a typedef and a struct with the same name are resolved by explicit name mappings, and are an error if no mapping is given.

### 5.6 Types the initial version rejects

The initial version rejects bitfields, unions, anonymous aggregates, pointers, function pointers, variable-length arrays, recursive types and floating point.
By convention, shared definitions also do not use `long`, `size_t` or types whose width depends on the pointer width, since their width is not fixed.
The result of resolving typedefs in BTF does not always reveal their origin, so cross-ABI checks are used as well.

For protocols that need bitfields, the C header is first written with fixed-width integers or byte arrays and mask constants.
The initial version does not drop named bitfields and carry on generating.
If getters/setters are generated in the future, a specification that distinguishes the C ABI bit layout from the bit positions on the wire will be added first.

## 6. Integration into the repository

### 6.1 Layout and module boundaries

The following layout is used.
The files in this section are implemented.

| Location | Role |
|---|---|
| `plugins/vxlan.c/vxlan_shared.h` | The original source of truth. Keeps the external include path |
| `cmd/packetdefs-gen/` | Host generation command in the root module. The BTF dependency is used from here |
| `internal/packetdefs/generate.go` | Registers what to generate, and `go:generate` |
| `internal/packetdefs/vxlan/manifest.json` | C type names and Go names, constant selection, type usage, storage order |
| `pkg/guest/packetdefs/vxlan/types_gen.go` | Generated value types, constants, layout information |
| `pkg/guest/packetdefs/vxlan/codec_gen.go` | Generated reading and writing of wire types |
| `pkg/guest/packetdefs/vxlan/helpers.go` | VNI helper functions, with their C counterparts noted |
| `pkg/guest/packetdefs/vxlan/layout_gen.json` | Normalized layout, input identification, generator format version |

From the manifest, the generator creates a C translation unit and an ELF in a temporary directory, and outputs Go after validation.
The temporary ELF is not embedded in guest as part of the distribution.
Input and output paths in the manifest are relative to the repository root, and the command is given the base directory explicitly.

Putting the output in a separate subpackage of `pkg/guest` lets each Go plugin import it through its existing guest dependency.
This subpackage imports neither the `guest` package itself nor `goshim`, so tests on the host can use it too.
Copying the generated types into each plugin tends to leave different generations of the same header around, so for VXLAN there is one shared package.
For headers specific to an external project, the same generator can also be used to write into each plugin's module.

If the source of truth moves to `include/xdperf/packetdefs/` or similar in the future, the header at the old path becomes a compatibility wrapper that only includes the new one.
The source of truth is not moved before external users have migrated, and the same definitions are not duplicated in two headers.

### 6.2 go:generate and the Makefile

The generation directive lives in the root module.
Running the generator with `go run` inside guest, which would add cilium/ebpf to guest's `go.mod`, is avoided.
`internal/packetdefs/generate.go` runs the following.

```go
//go:generate go run ../../cmd/packetdefs-gen -repo ../.. -manifest internal/packetdefs/vxlan/manifest.json
```

`make packetdefs-gen` runs `go generate` on this registration package.
`make packetdefs-check` runs the same generation into a temporary directory and compares it with the committed output.
`make build` and a normal `make vxlan.go` do not run generation implicitly; they use the committed pure Go code.
This keeps a missing clang, which generation needs, separate from ordinary users' Wasm builds.

`make bpf-gen` is still used to regenerate `pkg/coreelf`.
`src/xdp_prog.c` is not changed for packet definition generation, and no variables for keeping types are added to production BPF maps.
The C code for generation is confined to a dedicated temporary translation unit.

### 6.3 Toolchain and managing the output

The generated Go files and the layout record are committed.
Normal builds of Go plugins do not need clang, libclang, cgo or the BTF library.
For regeneration, a clang with BPF and wasm32 targets is provided, and the compiler, Go and dependency modules are pinned.
Type extraction alone does not need wasm-ld; the job that builds the C plugin itself to Wasm and checks it does.

The current `Dockerfile.bpf` specifies LLVM 22, but its base image uses a mutable tag.
A dedicated `Dockerfile.packetdefs` pins the image digests of Ubuntu 26.04 and Go 1.25.5 and the package versions of clang-22 and lld-22.
The existing BPF generation environment is not changed.
The apt repositories for the supporting packages are not snapshotted, so this does not guarantee that the whole environment can be reproduced exactly.
Dependency pinning includes the root module's replace, and the generator alone does not pull in the latest cilium/ebpf unconditionally.

The output contains no timestamps, absolute paths or temporary directory names.
The order of types and constants is fixed, so the content after Go formatting does not change between runs.
The input identification includes the SHA-256 of the preprocessed shared header with its transitive includes expanded, the SHA-256 of the manifest and the generator format version, so the pinned environment can be traced too.
Matching hashes alone are not taken as correctness; regenerated content and semantic checks are used as well.

### 6.4 Detecting drift in CI

The new check runs on PRs and on pushes to main, and fails if stale output is left behind.
An automatic commit like the one the current BPF generation CI makes is not used in place of a consistency check.
The following checks run in the dedicated CI `.github/workflows/packetdefs.yaml`.

1. Regenerate in the pinned environment and compare the set of expected files and their full content with the committed output.
   Additions, deletions and extra generated files are detected too, and the diff is shown without overwriting the working tree.
2. Compare the sizes, offsets, widths, signs and constants from normalized BTF between `bpfel` and `bpfeb`.
   The ELFs as a whole are not required to match.
3. Generate `_Static_assert`s from the values expected from BTF, and compile `sizeof`, `__builtin_offsetof`, `__alignof__` and the constant values for wasm32 as well to check them.
   This detects conditional compilation and ABI differences between BPF and wasm32; the initial version rejects types whose layout differs.
4. Test the guest module and the Go VXLAN module explicitly.
   The root tests alone are not enough.
5. Build small Go wasip1 and TinyGo usage examples and have them read and write the same known header on wazero.
   A successful cross build alone does not count as a check that it works.

CI is triggered by changes to the shared header, manifest, generator, output, dependency files and the generation container.
While there are few targets, running this lightweight job on every PR makes it easier to avoid path filters that miss transitive includes.
Mind the existing behavior where Wasm integration tests skip when the artifacts are missing: the dedicated job builds the Go and C versions explicitly and checks that they exist.

## 7. First application: VXLAN

### 7.1 Bringing in the header and types

First, with the current `vxlan_shared.h` as the source of truth, `vxlan_hdr`, `vx_inner_key` and the existing integer macros are registered in the manifest.
The header's include path, its property of working with built-in types only, and the implementation of `vx_load16/vx_load32` stay as they are.
No libc or Linux-specific includes are added to the header for the sake of type generation.

The VNI maximum `0xFFFFFF` currently exists separately in the C `main.c` and on the Go side.
During the migration, a shared constant such as `VX_VNI_MAX` is added to the source of truth, so that the input validation of both the C and Go versions refers to the same generated value.
Compile compatibility for external users is checked with that change included.
The C static checks also verify that the existing length constants agree with `sizeof(struct vxlan_hdr)`.

### 7.2 Replacing parts of the Go builder and configuration

The Go plugin imports `pkg/guest/packetdefs/vxlan` and replaces things in the following order.

1. Replace the VXLAN port, flags, lengths and VNI maximum in the builder with the generated constants.
   For the fixed lengths of Ethernet, IPv4 and UDP too, check that they match the lengths from the shared header, so that no number is duplicated.
2. Change `buildVXLANHeader` to build a `Header` with the helper functions and call `MarshalTo`.
   Allocating the buffer stays the job of the current builder and is not moved into the generated codec.
3. Derive the position of `vxlan.vni` from `vxlanStart + HeaderVNIOffset`.
   The VNI sweep keeps the current method of updating 4 bytes starting one byte before it.
   Check the layout in which the VNI is 3 bytes and the reserved byte before it can be included as 0, and fail generation or the tests if this changes.
4. Use `VX_OUTER_LEN` with the explicit understanding that it is the value without VLAN and without IPv4 options.
   With VLAN, add 4 bytes; in L2-only mode, do not create offsets for inner IP/UDP that do not exist.
5. Handle the configuration's `default:"4789"` as well.
   Go struct tags cannot embed a const, so `UnmarshalJSON` sets the generated constant before decoding.
   As with the current decoding after defaults are applied, omitted and null keep the default, and an explicit 0 stays 0.
   This approach is chosen because pointer types alone would need extra handling to reproduce the current behavior for omitted and null.
   The JSON field names and number format stay the same, and tests pin the current behavior for omitted, `null`, explicit 0 and arbitrary ports.
   An implementation that treats any 0 as unset, which would change the meaning of an explicit 0, is not used.

Generating the outer and inner Ethernet/IPv4/UDP with gopacket, checksum settings, IMIX weights, host imports and the JSON response remain existing responsibilities.
The shared header does not describe the whole frame structure or checksums, so their generation is not considered automated.
The Go VXLAN TX code does not need `InnerKey`, so only its type generation is checked, and it is not wired into TX for the sake of form.

### 7.3 Division of roles with the C version

The Go version is the option for writing generation logic with the existing SDK and gopacket while using the shared types and constants.
To use the same C function bodies on both the generating and observing sides, use the C plugin.
A mechanism to call inline C functions directly from standard Go wasip1 is not part of this plan.

Another setup using TinyGo's C interop is possible, but it is not presented as the same mechanism as standard Go.
Calling a separate C Wasm module from Go would need new design work on imports, memory and passing pointers, so it is not adopted as the initial solution for type sharing either.

Aligning both VXLAN plugins on the same configuration scheme or feature set is separate work.
Checks compare the 8-byte VXLAN header for the same VNI, and fields under common conditions.
Byte-for-byte equality is not required unconditionally for whole frames, which currently differ in MAC, payload, IMIX and checksum policy.

## 8. Staged implementation plan and completion criteria

Each stage below changes code and tests it.
Results are recorded after implementation.
Criteria that need the external Cilium source and environment are recorded separately from local unit tests.

| Stage | Work | Completion criteria (results of stages 1 to 5 in section 11.1, of stage 6 in section 11.2) |
|---|---|---|
| 1. Confirm that extraction works | Keep the two structs and the constant enum in a dedicated translation unit. Compare bpf2go `-type` with reading BTF | The header is 8 bytes, the VNI is 3 bytes at offset 4, the key has the expected 16-byte layout, and the target constants, expression macros included, can be read. Forgetting to keep a target is an error |
| 2. Limited generator | Implement the manifest, pure Go types, constants, codec, layout record and diagnostics for unsupported types | Rerunning generates the same content. Plain integers, arrays and packed unaligned layouts encode/decode correctly, and bitfields, unions and the like are rejected. Out-of-range constants and name collisions fail too |
| 3. Use in guest | Add the guest subpackage, VNI helper functions and Go/TinyGo usage fixtures | A normal build without clang can use the generated code, and Go/TinyGo results on wazero match known bytes. No eBPF or generator dependency enters guest |
| 4. Migrate the Go VXLAN | Replace the builder, VNI sweep and configuration defaults, and apply the shared VNI maximum to the C version too | The existing behavior for VLAN, L2-only, IMIX, inner checksum on/off, each sweep and input errors is kept. The hand-written duplicates of VXLAN length, flags, VNI position and default port are removed |
| 5. CI and distribution rules | Add the regeneration check, multi-ABI checks, per-module tests and a pinned container | A PR that changes the header, an expression macro, an array length or the manifest but skips generation fails. Extra generated files are detected too, and the check passes after a correct regeneration |
| 6. Check the connection with an external observer | Pin the version of the shared header and confirm compile and load with a real Cilium Datapath Plugin | Go traffic generated from the same header version can be observed, and the inner tuple and VNI match the expected values. Confirm in the target environment that the `memcpy` problem related to the shared header has not come back |

If, in stage 1, keeping types in BTF or getting the constants is not stable with the pinned toolchain, a decision is made on switching to the clang AST and layout API approach.
Even then, the public contract stays: pure Go output, specified byte order, explicit codecs and the CI comparison.

### 8.1 Test data for the conversion

A codec round trip alone cannot detect the case where Marshal and Unmarshal have the same bug.
So C functions, independent known byte strings and the existing decoder are combined.

- Use VNIs 0, 1, `0x010203` and `0xFFFFFF`.
  Confirm with both C's `vxlan_set_vni` and Go that the header for `0x010203` is `08 00 00 00 01 02 03 00`.
- Use `0x1234` and `0x01020304` in the generator fixtures with numeric fields, and compare against the BigEndian expected values.
  `vxlan_hdr` alone cannot catch mistakes in multi-byte integer conversion.
- Confirm that every too-short input length returns an error and leaves the extra space unchanged.
  Also check reading and writing with nonzero reserved fields, to keep the generic codec apart from the constructor for normal packets.
- Keep the existing Go builder tests and the gopacket decode.
  The integration tests check the 4-byte range of the VNI sweep and that the reserved bytes are kept.
- Also prepare inputs for which generation must fail, such as removing the C keep variables, a missing target macro, a sign mismatch, or implicit padding added to a wire type.

These definition generation and codec tests need neither BPF loading into the kernel nor root privileges.
Checks of the actual TX path and of loading in Cilium are kept separate, as later tests that need privileges.

## 9. Risks and open questions

| Issue | Initial policy and information needed to decide |
|---|---|
| Meaning not kept in BTF | The manifest must specify the wire/internal key class and the byte order. Nothing is inferred from type names or comments alone |
| Storage order of `vx_inner_key` and the header comment | Storage order confirmed in stage 6. A key built from numbers with `vx_load32` / `vx_load16` and `vxlan_vni` is in the byte order of the host running BPF (little-endian on the tested x86_64). Exchanging this external map with Go uses the same order. Only type and layout generation is kept, with no codec added. The incorrect `network byte order` comment will be fixed in the next header revision, which updates the pinned hash and the output (section 11.2) |
| Types and enums being dropped | Reference them from variables with storage in the dedicated translation unit, and check that they exist after compilation. `-type` or debug options alone are not taken to guarantee they are kept |
| C ABI differences | The bpfel/bpfeb comparison and the wasm32 static checks are mandatory. The initial version does not convert types that differ automatically |
| packed and implicit padding | The codec handles positions, separately from the Go memory layout. The initial version rejects implicit padding in wire types |
| Information in BTF types | Attributes and typedef origins may be lost. Alignment and the like are bridged into values on the C side. If more information is needed, the AST approach is reconsidered |
| Compatibility of enums and macros | Macros stay for now. They are not replaced with enums without checking external `#if` use. Support for 64-bit constants gets its own spec |
| Drift in function meaning | Functions are not translated automatically. The Go VNI helpers are checked against C with the same set of inputs, and CI is triggered by changes to the C functions too |
| External distribution of the source of truth | The header path stays, and the revision and content hash used on the external side are recorded. CI in this repository alone cannot detect old external copies |
| Scope of the external Cilium check | Compile, load and traffic confirmed with the measurement variant `DPP_MODE=6` on Cilium v1.20.3. The environment, the reproduction steps and how much of the external variant is kept are recorded in section 11.2 |
| Pinning the toolchain | Starting from LLVM 22, test the combination with the fork's BTF reader. Updates are checked with the regeneration diff and fixtures in the same change |
| Differences between Go and TinyGo | The output brings in no `unsafe`, `structs.HostLayout` or eBPF loader, and is run on the target TinyGo version |
| Versions of the SDK and output | Following how guest is published, the C header identification and the Go output ship in the same change. Breaking field changes are treated as public API changes |

The initial release covers generating the VXLAN types and integer constants, explicit wire codecs, migrating the Go plugin, and detecting drift by regeneration.
To call agreement with the external observer done, the stage 6 check record is also needed.
If the external environment cannot be checked yet, that test is recorded as not done, separately from the consistency checks within the repository.

## 10. Test scope of this work and data retention

Stages 1 to 5 check the generator's failure conditions, multiple ABIs, Wasm execution with Go and TinyGo, and byte equality with the existing VXLAN output.
The output of the Go builder and plugin is captured before the migration, and the whole frames and the meaning of the JSON responses are compared with the output after it.
The change is not aimed at performance and does not touch the TX hot path, so no traffic performance comparison is made.
If performance measurements are added, they use the mean paired difference and a 95% confidence interval from the t distribution.
The raw logs of stages 1 to 5 from that time and the pre-migration Wasm were not kept.
The fixtures and test code in the repository remain, but they do not allow the logs from that time to be rechecked.
For stages 1 to 5, the repository keeps small test fixtures, check scripts and the results in this design document.
The data kept for stage 6, and the logs not included, are described in section 11.2.

For related designs, see [mixed variants](design_mixed_variants.md), [TCP flow templates](design_tcp_flow_template.md) and [XDP TCP](design_xdp_tcp.md).
The types generated here are guest value types and do not replace the ABI of those BPF maps or of the TCP state.

## 11. Implementation record

The generator requires an explicit Go name for every field in the manifest.
It checks the field order and set of each struct, the wire/internal distinction and the wire storage order, and rejects unsupported types with the field path.
Exposing named enums as value types, and nested structs, are not in the initial version.
The current source of truth does not need them, and this avoids adding generation APIs that fill in unconfirmed meaning.
Integer constants and alignments are obtained from keep enums evaluated by the C compiler.

In the bpf2go comparison, automatic type selection from the keep global variables duplicated the explicit `-type`, so `-no-global-types` was added.
This check remains as `TestBpf2goExtraction`, and the final output contains no bpf2go loader or ELF.
Extraction through BTF worked reliably, so switching to the AST approach was not needed.

For the Go default port, `GeneratorRequest.UnmarshalJSON` sets the generated constant and then decodes.
Other fields set by the existing defaults processing are carried over to the alias.
The behavior that omitted and null give 4789, an explicit 0 gives 0, and any other given value is kept, was compared with the actual output from before the migration.
The JSON fixtures for 8 VXLAN conditions were captured before the migration from the Wasm of main 7b16bbc, and the comparison covers the diff and checksum metadata as well as whole frames.

The Go/TinyGo fixtures are built as separate modules that import only the new package, and run on wazero.
On the host, the `pkg/guest` package itself and `packetdefs/...` are tested.
The existing `goshim` has Wasm imports, so `go test ./...` for the host cannot compile it; it is tested by building and running the Wasm plugins.

In OCR, 2 principal and 2 quality reviewers checked independently.
A problem where a same-width float and `_Bool` on wasm32 passed the size and sign checks alone was fixed by adding integer-only operations, explicit rejection of `_Bool`, and rejection fixtures.
Both reviewers who raised the original findings reran and confirmed the fix.

Running lint over everything also found existing bugs.
The JSON check `jq -e empty` returns exit code 4 even for valid JSON, so it was changed to `jq empty`.
YAML indentation and existing trailing whitespace were cleaned up as well, in a separate commit, 7ec17e1.

The raw logs of stages 1 to 5, the pre-migration Wasm and the container logs were not kept.
The original working directory has been deleted.
The [pre-migration JSON fixtures](../../pkg/plugin/testdata/vxlan_before/) and the [test code](../../internal/packetdefs/) remain in the repository.
No performance measurement was made, and no claim is made about PPS improving or degrading.

### 11.1 Test results

| Test | Result |
|---|---|
| Extraction of types and constants with bpf2go and BTF | Passed. Header 8, align 1, VNI offset 4/size 3, InnerKey 16/align 4 |
| Normalized comparison of bpfel and bpfeb, wasm32 static checks | Passed |
| Codec for packed multi-byte integers and arrays | Passed on the host for both big and little endian |
| Short buffers, reserved fields, keeping the following payload | Passed |
| Unsupported types, out-of-range constants, Go name collisions, ABI and type kind mismatches | Generation failed as expected |
| Changes to macro expressions, includes, array lengths and the manifest; missing and extra output | Missing regeneration detected; passed after regeneration |
| Go 1.25.5 and TinyGo 0.39.0 builds and wazero runs | Both passed |
| Full byte comparison of Go VXLAN before and after the migration | All 8 conditions match |
| sudo race for the guest package, the generated package and the VXLAN builder | Passed |
| Regeneration comparison and dedicated race in the pinned container | Passed |
| Lint of all files, and of the generated package and builder | Passed |
| `make build` and `make test-runnable` | Passed |
| `make test` for the whole root | All packages passed sudo race (no skips) |
| 12 scenarios of `make examples` | 12/12 passed, 0 failures and 0 skips |
| OCR review | Required fixes resolved, APPROVE |
| Stage 6 with a real Cilium Datapath Plugin | Passed on 2026-10-21 within the scope stated at the top. The inner tuple and VNI of the Go/C versions, and the counters against the number actually sent, matched. Attach and load state recorded as observations made during the work (section 11.2) |

### 11.2 Stage 6 check with the Cilium Datapath Plugin

On 2026-10-21, compile, load and a check against generated traffic were done on an external observer that uses the shared header.
This check is about sharing the definitions and agreement of the observed results; it is not a performance comparison.

#### Environment and pinned inputs

| Item | Condition |
|---|---|
| Host | Ubuntu 26.04, kernel 7.0.0-38-generic, x86_64 |
| Cluster | kind v0.33.0, Kubernetes v1.37.0, 1 control plane and 2 workers |
| Cilium | v1.20.3, veth, TCX, native routing, kube-proxy replacement |
| XDPerf and shared header | `plugins/vxlan.c/vxlan_shared.h` from main `58573baf6c6d63869a3c7421ff21811717c2dab5` (after the change in #127) |
| Observer | Cilium v1.20.3 `examples/datapath-plugin` with the measurement variant `DPP_MODE=6` applied |
| BPF compile | clang-22, `-O2 -g --target=bpf -mcpu=v3` |

The SHA-256 hashes of the shared header and the Go output are as follows.
The latter is the content hash of `pkg/guest/packetdefs/vxlan/types_gen.go`.

```text
5fa16267b36e75a380a8abfc58b8367a8208f7465ce9cb8114652cda577e459a  plugins/vxlan.c/vxlan_shared.h
977e83cfa2243fd7741220c5fc52c517a9c58a48aa2c3812464c786a8a128656  pkg/guest/packetdefs/vxlan/types_gen.go
```

The variant includes the shared header and turns the inner IPv4 addresses, UDP ports and VNI into numbers with `vx_load16` / `vx_load32` and `vxlan_vni`.
`dpp_vx_flows` was defined as an `LRU_HASH` of up to 65,536 entries, with `struct vx_inner_key` as the key and a counter as the value.
The check fixed the inner protocol to UDP, and the key has no protocol number field.
Counting is done only in the skb hook; the other hooks are empty.
[objects.txt](../ja/benchmarks/stage6-cilium/objects.txt), regenerated from the four `.o` files of that time, records the SHA-256 of each object and that `__bpf_trap` and `trace_printk` both occur 0 times.
That loading through `CiliumDatapathPlugin` attached 182 hooks with no verifier errors (the Datapath Plugin DaemonSet was Running, with no restarts after loading) is an observation made during the work.
Its raw logs contain host IP addresses and are not included.

#### Layout and key storage order

An excerpt of the BTF of `skb_bpfel.o` on the Cilium side is in [objects.txt](../ja/benchmarks/stage6-cilium/objects.txt).
It shows the following layout, which matched the [generated layout](../../pkg/guest/packetdefs/vxlan/layout_gen.json).

| Type or field | Size or offset (bytes) |
|---|---|
| `vx_inner_key` | size 16 |
| `saddr` | offset 0 |
| `daddr` | offset 4 |
| `sport` | offset 8 |
| `dport` | offset 10 |
| `vni` | offset 12 |

One raw key read from the map is `0100a8c00200a8c00004c41367000000`.
It corresponds to `192.168.0.1:1024 -> 192.168.0.2:5060`, VNI 103.
Each field stores the number returned by the read function in the byte order of the host running BPF, so on the tested x86_64 it is little-endian.
For example, the source `192.168.0.1` is the number `0xc0a80001`, and its bytes in the key were `01 00 a8 c0`.

This observer's key is in the byte order of the host running BPF, not in network order.
The pinned shared header still has the comment `network byte order`, but it does not match this assignment code or the raw bytes.
Exchanging Go's `InnerKey` with this external map likewise requires reading and writing in the byte order of the host running BPF, at the generated offsets.
This change adds no codec or new API for `InnerKey`; it records only the conclusion about storage order.
This conclusion applies to this observer, which converts the fields to numbers before assigning them; it does not change network order in packets.

#### Checking the generated traffic

XDPerf `58573ba` sent at 20,000 pps with parallelism 1, using generic XDP on `eth0` of the client Pod (on kind node `xdp-worker`).
The destination was the Pod IP of the responder Pod (on kind node `xdp-worker2`), with the outer UDP source port fixed at 49152.
The observation point is `dpp_vx_flows` of the `before` hook attached to `from_container` of the client's lxc.
The inner packets were `192.168.0.1 -> 192.168.0.2` with UDP destination port 5060.

| Run | TX conditions | Actually sent | Observed in the map |
|---|---|---|---|
| A | Go `vxlan.go`, VNI 100 to 115, inner source port 1024, 128 bytes | 16,000 | 16 keys × 1,000, 16,000 in total |
| B | Go version, VNI fixed at 200, inner source ports 65280 to 65535 with `vary_inner_port` | 24,000 | 256 keys, 93 or 94 each, 24,000 in total. Ports contiguous |
| C | C `vxlan.c`, VNI 300, `inner_sport_base=65280`, `inner_flows=256` | 24,000 | Same distribution as Go run B, 24,000 in total |

Source IP, destination IP, destination port and VNI all matched the expected values.
Runs B and C specified `--count 25600`, but because `--pps` truncates to whole batches, 24,000 packets were actually sent.
The counters were checked against the number actually sent, and matched.
At the time a batch was 2,000 packets, so 12 batches × 2,000 = 24,000.
The fix for this truncation is handled in [PR #133](https://github.com/takehaya/xdperf/pull/133) and is not part of this check.

[runA.json](../ja/benchmarks/stage6-cilium/runA.json) is the dump after run A, and [runBC.json](../ja/benchmarks/stage6-cilium/runBC.json) the dump after runs B and C.
The latter still holds the keys from run A, so it is aggregated separately for VNI 100 to 115, 200 and 300.
For the collection script and how to read the data, see the [README of the saved data](benchmarks/stage6-cilium/README.md).

#### Reproduction steps and what is kept

The CLI flags and `--cfg` used in each run are as follows.
Replace `<client-pod-ip>`, `<responder-pod-ip>` and `<client-mac>` with the values of each Pod.
`<gateway-mac>` is the MAC of the client Pod's default gateway (Cilium's lxc).
Put the WASM files in each Pod's plugin search path.

Run A:

```sh
xdperf run --device eth0 --xdp-mode generic --pps 20k --parallelism 1 \
  -L go -p vxlan.go --count 16000 \
  --cfg '{"src_ip":"<client-pod-ip>","dst_ip":"<responder-pod-ip>","dst_mac":"<gateway-mac>","is_arp_resolve":false,"src_port":49152,"vni_start":100,"vni_end":115,"inner_src_ip":"192.168.0.1","inner_dst_ip":"192.168.0.2","inner_src_port":1024,"inner_dst_port":5060,"imix_sizes":[128],"imix_weights":[1]}'
```

Run B (based on the settings of A, with the VNI, inner source port and port sweep changed):

```sh
xdperf run --device eth0 --xdp-mode generic --pps 20k --parallelism 1 \
  -L go -p vxlan.go --count 25600 \
  --cfg '{"src_ip":"<client-pod-ip>","dst_ip":"<responder-pod-ip>","dst_mac":"<gateway-mac>","is_arp_resolve":false,"src_port":49152,"vni_start":200,"vni_end":200,"inner_src_ip":"192.168.0.1","inner_dst_ip":"192.168.0.2","inner_src_port":65280,"inner_dst_port":5060,"imix_sizes":[128],"imix_weights":[1],"vary_inner_port":true}'
```

Run C (outer `src_port` at its default of 49152, `payload` at its default of 18 bytes):

```sh
xdperf run --device eth0 --xdp-mode generic --pps 20k --parallelism 1 \
  -L c -p vxlan.c --count 25600 \
  --cfg '{"src_mac":"<client-mac>","dst_mac":"<gateway-mac>","src_ip":"<client-pod-ip>","dst_ip":"<responder-pod-ip>","vni":300,"inner_src_ip":"192.168.0.1","inner_dst_ip":"192.168.0.2","inner_dport":5060,"inner_sport_base":65280,"inner_flows":256}'
```

The measurement variant lives outside the repository and is not brought into this repository.
Its source and a Cilium v1.20.3 working environment must be prepared separately; the data saved in this repository alone is not enough to rebuild or reload the Plugin.
The main steps are as follows.

1. Apply the external `variants.patch` to `examples/datapath-plugin` of Cilium v1.20.3, and put `variant.h` in the BPF source directory.
   Make the `vxlan_shared.h` with the hash above includable from the same directory, and build with `DPP_MODE=6`.
   Confirm that no `__bpf_trap` or `trace_printk` remains in any of the 4 objects, including those other than skb, and check the BTF layout.
2. Rebuild the Go binary that embeds the `.o` files to make the Plugin image, and load it into kind.
   Enable it with `CiliumDatapathPlugin`, and check that the hooks attach and whether there are verifier errors.
3. Send Go/C traffic under the conditions in the table above, and read the map that belongs to the client's lxc.
   [s6dump.py](../ja/benchmarks/stage6-cilium/s6dump.py) finds the program ID of `from_container` in the kind node's network namespace, and identifies the map from the tracing link's target and the `before` name.
   It interprets the raw `bpftool -j` keys with `struct.unpack("<IIHHI", ...)` according to the BTF offsets, and sorts them by VNI and inner source port.
   The little-endian setting in this script is for the x86_64 environment of that time.
4. After the check, remove the Plugin and compare the host state.
   That the host's upstream NIC XDP/tc, cgroup root, routes, nft line count and external connectivity showed no differences at three points (before the work, after loading, and at the end) is an observation made during the work.
   Its raw logs contain host IP addresses and are not included.

What is kept is `s6dump.py`, `runA.json`, `runBC.json`, `objects.txt` and an explanatory README.
`host_*.txt`, which contains host IP addresses, the binaries and the external variant are not committed.

# Network Order Constants

Shows network-byte-order constants in High Level IL the way you would write
them in C. A port stored in a `sockaddr_in` reads `htons(443)` instead of
`0xbb01`, and an address reads `inet_addr("10.0.0.5")` instead of `0x500000a`.

```c
// High Level IL without the plugin          // with the plugin
var_28.sin_family = 2;                       var_28.sin_family = 2;
var_28.sin_port = 0xbb01;                    var_28.sin_port = htons(443);
var_28.sin_addr.s_addr = 0x500000a;          var_28.sin_addr.s_addr = inet_addr("10.0.0.5");
```

The rendering is driven by types: structure fields (`sockaddr_in.sin_port`,
`in_addr.s_addr`, `tcphdr.dest`...), network typedefs (`in_port_t`, `in_addr_t`,
`__be16`, `__be32`...) and the fields, typedefs and single constants you mark
yourself. Only how constants are *displayed* changes; the analysis, the types
and the bytes stay as they are.

Everything runs locally. The plugin makes no network connections and collects
no telemetry.

## Background

This plugin implements two open feature requests for Binary Ninja:

- [#6061 Integer endianness as a type annotation](https://github.com/Vector35/binaryninja-api/issues/6061):
  mark a structure field (for example `struct sockaddr_in::sin_port`) as
  network, big- or little-endian and see assigned constants rendered as
  `htons(N)`.
- [#6676 IntegerDisplayType for IP Address and Port](https://github.com/Vector35/binaryninja-api/issues/6676):
  read IP addresses and ports stored in a `sockaddr_in`, for example a C2
  address that malware embeds in its data.

Other tools have touched the same problem from the data side, and credit goes
to them for the idea: Ghidra lets you switch a data item's byte order in its
*Data > Settings* (`Endian`), and IDA can show data items through custom data
formats registered from its SDK or IDAPython (`register_custom_data_format`),
which people have used to display IP addresses and ports. This plugin applies
the same idea to constants in decompiled code and drives it from types, so a
single rule covers every use of a field.

## Usage

1. Open a binary and go to High Level IL (or Pseudo C). Constants assigned to
   or compared with socket fields and network typedefs are rendered at once.
2. For your own structures, put the cursor on a line such as
   `config->c2_port = 0x5c11` and choose *Plugins > Network Order > Mark at
   cursor...*. Pick the field, typedef or constant and how it is stored
   (*Port*, *IPv4 address*, ...). The function is re-analyzed and shows
   `htons(4444)`.
3. To unmask a `sockaddr_in` embedded in data, select its first byte and choose
   *Network Order > Decode network-order data at address*.

## Commands

All commands are under *Plugins > Network Order* and in the command palette.

| Command | Context | What it does |
| --- | --- | --- |
| `Mark at cursor...` | HLIL line | Lists the structure fields, typedef names and 2- or 4-byte constants of the current line and marks the one you pick with a kind (see below). A field is listed under the structure's own name (`sockaddr_in.sin_port` for a variable of type `SOCKADDR_IN`), so the mark applies however the structure is spelled. The default kind is the current mark, otherwise *Port* for 2 bytes and *IPv4 address* for 4 bytes. |
| `Unmark at cursor...` | HLIL line | Removes a mark from the current line, including a field mark made under another spelling of the structure or on `*`; asks which one when the line has several. |
| `Mark type or field by name...` | view | Marks a typedef (`my_port_t`) or a structure field (`my_config.c2_port`, `struct my_config.c2_port`, or `*.c2_port` for every structure) without going to a use of it. |
| `Unmark...` | view | Lists every mark of the binary and removes the one you pick. |
| `Show rules and marks` | view | Report of your marks, the kinds and the built-in rules. |
| `Clear all marks` | view | Removes every mark of the binary (asks first). |
| `Decode network-order data at address` | address | Reads 28 bytes and shows them as a `sockaddr_in` or `sockaddr_in6` when a family value starts there, and the first 2, 4 and 16 bytes as a network-order port, IPv4 address and IPv6 address. |

After a mark changes, the function at the cursor and the functions that
reference the marked structure or typedef (at most 256) are re-analyzed so open
views show the new rendering.

## Kinds

| Kind | Stored as | Shown as |
| --- | --- | --- |
| `port` | 16-bit, network order | `htons(443)`, the port in decimal |
| `ipv4` | 32-bit, network order | `inet_addr("10.0.0.5")` |
| `net16` | 16-bit, network order | `htons(0x800)` |
| `net32` | 32-bit, network order | `htonl(0x7f000001)` |
| `net` | 16 or 32 bits, network order | `htons(0x2001)` for a 2-byte constant, `htonl(0x20010db8)` for a 4-byte one |
| `be16` | 16-bit, big-endian | `htons(0x800)` on little-endian targets, unchanged on big-endian ones |
| `be32` | 32-bit, big-endian | `htonl(0x...)` on little-endian targets, unchanged on big-endian ones |
| `le16` | 16-bit, little-endian | `__builtin_bswap16(0x...)` on big-endian targets, unchanged on little-endian ones |
| `le32` | 32-bit, little-endian | `__builtin_bswap32(0x...)` on big-endian targets, unchanged on little-endian ones |
| `host` | host order | never rendered; use it to switch a built-in rule off for one field or typedef |

The byte swap follows the target: on a little-endian target `0xbb01` becomes
port 443, on a big-endian target (MIPS, PowerPC firmware) the stored value
`0x1bb` already is 443 and is shown as `htons(443)` without a swap. The
network-order kinds always show the conversion, because it documents that the
field is in network order; `be*` and `le*` show one only when the stored order
differs from the target's. A 16-bit kind also applies to a 4-byte constant whose
value fits in 16 bits, such as a port passed as an `int` argument. `net` is
for regions such as an IPv6 address that code writes 2 or 4 bytes at a time;
it follows the size of each constant.

## Built-in rules

Fields:

| Structure | Field | Kind |
| --- | --- | --- |
| `sockaddr_in` | `sin_port` | `port` |
| `sockaddr_in` | `sin_addr` | `ipv4` |
| `sockaddr_in6` | `sin6_port` | `port` |
| `sockaddr_in6` | `sin6_flowinfo` | `net32` |
| `sockaddr_in6` | `sin6_addr` | `net` |
| `in_addr` | `s_addr`, `S_addr` | `ipv4` |
| `in6_addr` | `__u6_addr16`, `u6_addr16`, `s6_addr16`, `Word` (elements) | `net16` |
| `in6_addr` | `__u6_addr32`, `u6_addr32`, `s6_addr32` (elements) | `net32` |
| `in6_addr` | `__in6_u`, `__u6_addr`, `in6_u`, `u`, `__u6_addr8`, `u6_addr8`, `s6_addr`, `Byte` | `net` |
| `ip_mreq` | `imr_multiaddr`, `imr_interface` | `ipv4` |
| `ip` | `ip_src`, `ip_dst` | `ipv4` |
| `iphdr` | `saddr`, `daddr` | `ipv4` |
| `iphdr` | `tot_len`, `id`, `frag_off` | `net16` |
| `ip6_hdr` | `ip6_src`, `ip6_dst` | `net` |
| `ipv6hdr` | `saddr`, `daddr` | `net` |
| `ipv6hdr` | `payload_len` | `net16` |
| `tcphdr` | `source`, `dest`, `th_sport`, `th_dport` | `port` |
| `tcphdr` | `seq`, `ack_seq`, `th_seq`, `th_ack` | `net32` |
| `tcphdr` | `window`, `th_win` | `net16` |
| `udphdr` | `source`, `dest`, `uh_sport`, `uh_dport` | `port` |
| `udphdr` | `len`, `uh_ulen` | `net16` |
| `ethhdr` | `h_proto` | `net16` |
| `ether_header` | `ether_type` | `net16` |
| `arphdr` | `ar_hrd`, `ar_pro`, `ar_op` | `net16` |

The Windows spellings `SOCKADDR_IN`, `SOCKADDR_IN6`, `SOCKADDR_IN6_LH`,
`SOCKADDR_IN6_W2KSP1`, `IN_ADDR`, `IN6_ADDR` and `IP_MREQ` are recognized too,
and so is any typedef of these structures. Your field marks follow the same
spellings: a mark on `SOCKADDR_IN.sin_port` also applies where the structure
is spelled `sockaddr_in`, and the other way round. A field inside an anonymous
union (`in_addr.S_un.S_addr` on Windows, `in6_addr.__in6_u.__u6_addr32[i]` on
Linux) counts as a field of the nearest named structure around it.

Typedefs:

| Typedef | Kind |
| --- | --- |
| `in_port_t` | `port` |
| `in_addr_t` | `ipv4` |
| `n_short` | `net16` |
| `n_long` | `net32` |
| `__be16`, `be16`, `be16_t`, `rte_be16_t` | `be16` |
| `__be32`, `be32`, `be32_t`, `rte_be32_t` | `be32` |
| `__le16`, `le16`, `le16_t`, `rte_le16_t` | `le16` |
| `__le32`, `le32`, `le32_t`, `rte_le32_t` | `le32` |

A typedef of a typedef counts as well: values of `typedef in_port_t my_port_t`
are ports.

### Where a constant is recognized

The renderer looks at the expression around each 2- or 4-byte integer
constant (through up to two `zx`/`sx`/low-part casts):

- assignments to a structure field, an array element of a field, or a typed
  variable: `addr.sin_port = 0xbb01`, `p->sin_addr.s_addr = ...`;
- variable initializations: `in_port_t port = 0xbb01`;
- `==` and `!=` comparisons: `if (addr.sin_port == 0x5000)`;
- structure initializers;
- call arguments, using the parameter types of the callee's prototype;
- `return` values, using the function's return type;
- `switch` cases on a field: `switch (eth->h_proto) { case 0x8: ... }`;
- and the constant's own type.

An access that stays inside one member counts as that member (a 4-byte write
into the middle of `sin6_addr`), but one that starts inside a member and runs
past its end (`addr.__offset(0x3).w`, half of `sin_port` and half of
`sin_addr`) belongs to no field and is not rendered.

### Precedence

The first match wins:

1. a mark on the constant itself (instruction address and value),
2. a mark on the structure field (the structure's name as written, then its
   other spellings, then `*`),
3. a mark on one of the typedef names the value flows into,
4. a built-in field rule,
5. a built-in typedef rule.

A `host` mark therefore switches a built-in rule off, and built-in rules can be
switched off altogether with the setting `netOrder.builtinRules`.

### Merged stores

Compilers merge `sin_family = AF_INET; sin_port = htons(4444);` into a single
32-bit store, which High Level IL shows as an access wider than the first
member (`var_28.__offset(0x0).d = 0x5c110002`). When such an access exactly
covers two or more members and one of them is a network-order member, the
constant is shown member by member:

```c
var_28.__offset(0x0).d = AF_INET | htons(4444) << 16;
```

`AF_INET6` is named according to the target's operating system (10 on Linux,
23 on Windows, 30 on macOS and iOS, 28 on FreeBSD, 24 on OpenBSD and NetBSD).
Members without a kind are shown as hex and left out when they are zero. In a
context that binds tighter than `|`, the whole expression is put in
parentheses.

## Plausibility filter

| Setting value | Renders |
| --- | --- |
| `normal` (default) | Everything a rule matches except: 0 (it reads the same in both byte orders), ports outside 1-65535, and the IPv4 addresses `0.0.0.0/8` and `255.255.255.255`. |
| `strict` | `normal`, minus ports that are multiples of 256 and IPv4 addresses in `240.0.0.0/4` or ending in `.0.0.0`. These are what a small host-order number turns into when byte-swapped (`sin_port = 80` without `htons` shows as port 20480), so the value most likely was never in network order. |
| `off` | Every value a rule matches, including 0. |

## Settings

Under *Settings > Network Order Constants*:

| Key | Default | Meaning |
| --- | --- | --- |
| `netOrder.enabled` | `true` | Render network-order constants. |
| `netOrder.builtinRules` | `true` | Use the built-in field and typedef rules. Your marks apply either way. |
| `netOrder.plausibility` | `normal` | `normal`, `strict` or `off`, see above. |

Changes are read within a second and apply the next time Binary Ninja renders
a function.

## Marks

Marks are stored in the binary view's metadata under the key `netOrder.marks`
(a small JSON document), so they are saved in the `.bndb` and come back when
the database is reopened. A binary holds at most 10,000 marks; names are limited
to 256 characters. Stored marks that cannot be parsed are ignored with a warning
in the log. When a command changes a mark it reads the stored marks again
first; if the database cannot be read at that moment, the command reports the
error and changes nothing, so a failed read never overwrites your marks.

## Decoding data

`Decode network-order data at address` recognizes both socket address layouts
in use: a 16-bit `sa_family_t` in host byte order (Linux, Windows) and the BSD
layout with a `sin_len` byte followed by an 8-bit family (macOS, FreeBSD,
OpenBSD, NetBSD). `sin_len` must be 0 or the structure's size. Ports, flow
info and addresses are read in network order, the IPv6 scope id in host order.
IPv6 addresses are printed in RFC 5952 form (`2001:db8::1`, `::ffff:10.0.0.5`).

```
Bytes at 0x404000: 02 00 11 5c 0a 00 00 05 00 00 00 00 00 00 00 00
sockaddr_in (16-bit family): AF_INET (2), port 4444, address 10.0.0.5
Read as network-order values:
  port (2 bytes): 512
  IPv4 address (4 bytes): 2.0.17.92
  IPv6 address (16 bytes): 200:115c:a00:5::
```

## Performance

Binary Ninja calls a Python constant renderer for every constant it renders,
holding the GIL. The renderer accepts only 2- and 4-byte integer types (and
typedefs of that width) in its type check, skips 0, reads the settings at most
once per second and stops before touching the binary view when no field,
typedef or marked constant can match. Disable it with `netOrder.enabled` if a
very large function renders slowly.

## Limitations

- Constants are rendered in High Level IL and its language views (Pseudo C,
  Pseudo Rust...) only, not in disassembly, Low or Medium Level IL, and not in
  the linear view's data variables. Use `Decode network-order data at address`
  for data.
- Only 2- and 4-byte constants are rendered. A merged 8-byte store (family,
  port and address in one `mov`) keeps its plain value.
- A merged store is recognized only when High Level IL shows it as a structure
  field access wider than the member it starts at. Stores through casted
  pointers (`*(uint32_t*)&var_28 = ...`) are not.
- A field is identified by the name of the structure that directly contains
  it, so a mark on `my_config.port` does not apply to `port` fields of other
  structures nested inside `my_config`.
- Ports and addresses that are computed at run time, or loaded from data, are
  not constants and are not rendered.

## Python API

The decision logic is a pure standard-library package (`net_order/core`)
without any Binary Ninja dependency:

- `core.byteorder`: `bswap16`, `bswap32`, `bswap64`, `bswap(value, width)`,
  `htons`, `htonl`, `ntohs`, `ntohl` (with an optional `host_big_endian`) and
  `stored_to_logical`, which swaps exactly when the stored and host byte orders
  differ.
- `core.addresses`: `int_to_ipv4`, `ipv4_from_bytes`, `format_ipv6` (RFC 5952),
  `is_plausible_port`, `is_plausible_ipv4`.
- `core.rules`: `ConstantContext`, `FieldRef`, the built-in tables and
  `resolve_kind`.
- `core.marks`: `MarkSet` (immutable, JSON round trip), `Target` and
  `parse_name_target`.
- `core.formatting`: `render` and `render_composite`, which return a list of
  typed text pieces.
- `core.engine.decide(value, width, context, marks, options)`: the whole
  decision for one constant.
- `core.sockaddr`: `decode_sockaddr` and `describe_bytes`.

```python
from net_order.core import ConstantContext, FieldRef, MarkSet, decide

context = ConstantContext(field=FieldRef(("sockaddr_in",), "sin_port"))
decide(0xBB01, 2, context, MarkSet()).text          # 'htons(443)'
decide(0x01BB, 2, context, MarkSet(), host_big_endian=True).text  # 'htons(443)'
```

Malformed input (stored marks, typed names, out-of-range values, and arguments
of the wrong type, such as a `FieldRef` whose field name is not a string)
raises `core.ParseError` (a `ValueError`) and nothing else. Kinds and
plausibility levels may be passed as their string values (`"port"`,
`"strict"`).

## Installation

Clone (or copy) this repository into the Binary Ninja user plugin folder
(*Plugins > Open Plugin Folder...*) and restart Binary Ninja. It needs Binary
Ninja build 10601 or newer, whose Python API has constant renderers, and Python
3.10 or newer. There are no third-party dependencies.

## Development

The tests run without Binary Ninja: `tests/fake_binaryninja` stands in for the
API calls the plugin makes, and `tests/conftest.py` puts it on `sys.path`.
`tests/test_api_conformance.py` keeps that stand-in honest: when a Binary Ninja
installation is found (or `BN_INSTALL_DIR` points at one), it parses the real
Python API with `ast` and checks the signatures, property names, enum values
and exports the plugin relies on; without an installation it is skipped.

| Environment variable | Effect |
| --- | --- |
| `BN_INSTALL_DIR` | Binary Ninja installation directory (the one that contains `python/binaryninja`) for `tests/test_api_conformance.py`. Without it, the test looks in the default install locations and skips when none exists, as on CI. |

No other test reads system binaries, the clock or the network; everything
else runs on bundled synthetic inputs.

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/
python -m coverage report
```

The coverage report covers `net_order/core` and fails below 90%.

## License

MIT, see [LICENSE](LICENSE).

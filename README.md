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

The plugin makes no network connections and collects no telemetry.

## Installation

Clone (or copy) this repository into the Binary Ninja user plugin folder
(*Plugins > Open Plugin Folder...*) and restart Binary Ninja. It needs Binary
Ninja build 10601 or newer, whose Python API has constant renderers, and Python
3.10 or newer. There are no third-party dependencies.

## Related feature requests and tools

This plugin covers part of what two open feature requests for Binary Ninja
ask for:

- [#6061 Integer endianness as a type annotation](https://github.com/Vector35/binaryninja-api/issues/6061):
  mark a structure field (for example `struct sockaddr_in::sin_port`) as
  network, big- or little-endian and see assigned constants rendered as
  `htons(N)`.
- [#6676 IntegerDisplayType for IP Address and Port](https://github.com/Vector35/binaryninja-api/issues/6676):
  read IP addresses and ports stored in a `sockaddr_in`, for example a C2
  address that malware embeds in its data.

radare2, Rizin and Cutter can already show an instruction's immediate as a
port or an IPv4 address, and Ghidra and IDA Pro offer related display options;
see *Prior art* below.

## Usage

1. Open a binary and go to High Level IL (or Pseudo C). Constants assigned to
   or compared with socket fields and network typedefs are rendered at once.
2. For your own structures, put the cursor on a line such as
   `config->c2_port = 0x5c11` and choose *Plugins > Network Order > Mark at
   cursor...*. Pick the field, typedef or constant and how it is stored
   (*Port*, *IPv4 address*, ...). The function is re-analyzed and shows
   `htons(4444)`.
3. To read a `sockaddr_in` stored in data, select its first byte and choose
   *Plugins > Network Order > Decode network-order data at address*. To find
   such structures without knowing where they are, choose *Plugins > Network
   Order > Find embedded socket addresses*.

## Commands

All commands are under *Plugins > Network Order* and in the command palette.

| Command | Context | What it does |
| --- | --- | --- |
| `Mark at cursor...` | HLIL line | Lists the structure fields, typedef names and 2- or 4-byte constants of the current line and marks the one you pick with a kind (see below). A field is listed under the structure's own name (`sockaddr_in.sin_port` for a variable of type `SOCKADDR_IN`), so the mark applies however the structure is spelled. The default kind is the current mark, otherwise *Port* for 2 bytes and *IPv4 address* for 4 bytes. |
| `Unmark at cursor...` | HLIL line | Removes a mark from the current line, including a field mark made under another spelling of the structure or on `*`; asks which one when the line has several. |
| `Mark type or field by name...` | view | Marks a typedef (`my_port_t`) or a structure field (`my_config.c2_port`, `struct my_config.c2_port`, or `*.c2_port` for every structure) without going to a use of it. |
| `Unmark...` | view | Lists every mark of the binary and removes the one you pick. |
| `Show rules and marks` | view | Report of your marks, the kinds and the built-in rules. |
| `Clear all marks` | view | Removes every mark of the binary (asks first). When the stored marks cannot be read, offers to discard them and keeps a copy (see *Marks*). |
| `Decode network-order data at address` | address | Reads 28 bytes and shows them as a `sockaddr_in` or `sockaddr_in6` when a family value starts there, and the first 2, 4 and 16 bytes as a network-order port, IPv4 address and IPv6 address. |
| `Find embedded socket addresses` | view | Scans the readable, non-executable segments for stored `sockaddr_in` and `sockaddr_in6` structures in a cancellable background task and lists them with their addresses (see *Finding socket addresses in data*). |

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
| `ICMP_ECHO_REPLY` | `Address` | `ipv4` |
| `MIB_TCPROW`, `MIB_TCPROW2`, `MIB_TCPROW_OWNER_PID`, `MIB_TCPROW_OWNER_MODULE` | `dwLocalAddr`, `dwRemoteAddr` | `ipv4` |
| `MIB_TCPROW`, `MIB_TCPROW2`, `MIB_TCPROW_OWNER_PID`, `MIB_TCPROW_OWNER_MODULE` | `dwLocalPort`, `dwRemotePort` | `port` |
| `MIB_UDPROW`, `MIB_UDPROW_OWNER_PID`, `MIB_UDPROW_OWNER_MODULE` | `dwLocalAddr` | `ipv4` |
| `MIB_UDPROW`, `MIB_UDPROW_OWNER_PID`, `MIB_UDPROW_OWNER_MODULE` | `dwLocalPort` | `port` |
| `MIB_IPNETROW` | `dwAddr` | `ipv4` |
| `MIB_IPADDRROW` | `dwAddr`, `dwMask` | `ipv4` |
| `MIB_IPFORWARDROW` | `dwForwardDest`, `dwForwardMask`, `dwForwardNextHop` | `ipv4` |

The Windows spellings `SOCKADDR_IN`, `SOCKADDR_IN6`, `SOCKADDR_IN6_LH`,
`SOCKADDR_IN6_W2KSP1`, `IN_ADDR`, `IN6_ADDR` and `IP_MREQ` are recognized too,
and so is any typedef of these structures. The IP Helper rows (the TCP and UDP
connection tables of `GetExtendedTcpTable`, `GetUdpTable` and `SetTcpEntry`, the
ARP, address and route tables) also match their structure tags with a leading
underscore (`_MIB_TCPROW`) and the versioned spellings `MIB_TCPROW_LH`,
`MIB_TCPROW_W2K`, `MIB_IPNETROW_LH`, `MIB_IPNETROW_W2K`, `MIB_IPADDRROW_XP` and
`MIB_IPADDRROW_W2K`; `ICMP_ECHO_REPLY` also matches its tag `icmp_echo_reply`.
Their port fields are `DWORD`s that hold the port in network order in the low
16 bits, which the 16-bit `port` kind covers (see *Kinds*). Your field marks follow the same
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
| `IPAddr`, `IPMask` | `ipv4` |
| `__be16`, `be16`, `be16_t`, `rte_be16_t` | `be16` |
| `__be32`, `be32`, `be32_t`, `rte_be32_t` | `be32` |
| `__le16`, `le16`, `le16_t`, `rte_le16_t` | `le16` |
| `__le32`, `le32`, `le32_t`, `rte_le32_t` | `le32` |

A typedef of a typedef counts as well: values of `typedef in_port_t my_port_t`
are ports. `IPAddr` and `IPMask` are the Windows address types of the ICMP and
ARP functions (`IcmpSendEcho`, `IcmpSendEcho2`, `SendARP`).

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
- the constant's own type.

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
switched off altogether with the setting `net_order.builtinRules`.

### Merged stores

Optimizing compilers can merge `sin_family = AF_INET; sin_port = htons(4444);`
into a single 32-bit store, which High Level IL shows as an access wider than
the first member (`var_28.__offset(0x0).d = 0x5c110002`). When such an access
exactly covers two or more members and one of them is a network-order member,
the constant is shown member by member:

```c
var_28.__offset(0x0).d = AF_INET | htons(4444) << 16;
```

`AF_INET6` is named according to the target's operating system (10 on Linux,
23 on Windows, 30 on macOS and iOS, 28 on FreeBSD and DragonFly, 24 on OpenBSD
and NetBSD, 26 on Solaris).
Members without a kind are shown as hex and left out when they are zero. An
`ipv4` member equal to 0 is shown as `htonl(INADDR_ANY)`. In a context that
binds tighter than `|`, the whole expression is put in parentheses.

## Plausibility filter

| Setting value | Renders |
| --- | --- |
| `normal` (default) | Everything a rule matches except: 0 (it reads the same in both byte orders), ports outside 1-65535, and the IPv4 addresses `0.0.0.0/8` and `255.255.255.255`. |
| `strict` | `normal`, minus ports that are multiples of 256 and IPv4 addresses in `240.0.0.0/4` or ending in `.0.0.0`. These are what a small host-order number turns into when byte-swapped (`sin_port = 80` without `htons` shows as port 20480), so the value most likely was never in network order. |
| `off` | Every value a rule matches, including 0. |

At every level, an IPv4 address of 0 is shown as `htonl(INADDR_ANY)` (any
local address, as in a `bind()` call) when the constant is assigned to or
compared with an `ipv4` structure field (`addr.sin_addr.s_addr = 0`), or has
the type of a built-in `ipv4` typedef (`in_addr_t`, `IPAddr`). A netmask or a
route destination (`IPMask`, `MIB_IPADDRROW.dwMask`,
`MIB_IPFORWARDROW.dwForwardMask` and `dwForwardDest`) is never named
`INADDR_ANY`, since 0 there means no mask bits or the default route. Other zeros, and `255.255.255.255` (`INADDR_BROADCAST` in a store but
`INADDR_NONE` when compared with the result of `inet_addr`), follow the table
above.

## Settings

Under *Settings > Network Order Constants*:

| Key | Title | Default | Meaning |
| --- | --- | --- | --- |
| `net_order.enabled` | Render network-order constants | `true` | `false` turns the renderer off (see *Performance*). |
| `net_order.builtinRules` | Built-in rules | `true` | Use the built-in field and typedef rules. Your marks apply either way. |
| `net_order.plausibility` | Plausibility filter | `normal` | `normal`, `strict` or `off`, see above. |

Changes are read within a second and apply the next time Binary Ninja renders
a function.

The first release used the keys `netOrder.enabled`, `netOrder.builtinRules` and
`netOrder.plausibility`. Each setting lists its old key as an alias, so a value
set under an old key carries over to the new one.

## Marks

Marks are stored in the binary view's metadata under the key `net_order.state`
(a small, versioned JSON document), so they are saved in the `.bndb` and come
back when the database is reopened. A binary holds at most 10,000 marks; names
are limited to 256 characters, and a change that would make the stored JSON
longer than 4,194,304 characters is refused with an error, so every saved set
can be read back. When a command changes a mark it reads the stored marks again
first; if the database cannot be read at that moment, the command reports the
error and changes nothing, so a failed read never overwrites your marks.

Stored marks that cannot be parsed (a corrupt entry, or one written by a newer
version of the plugin) are ignored by the renderer with a warning in the log.
The mark commands refuse to overwrite them and report why. `Clear all marks`
offers to discard them (it asks first) and keeps a copy of the entry under the
metadata key `net_order.state.corrupt`.

The first release stored the same document under `netOrder.marks`. Such marks
are read as before; the next change of a mark moves them to `net_order.state`
and removes the old entry. Opening a database does not change it.

## Decoding data

`Decode network-order data at address` recognizes both socket address layouts
in use: a 16-bit `sa_family_t` in host byte order (Linux, Windows) and the BSD
layout with a `sin_len` byte followed by an 8-bit family (macOS, FreeBSD,
OpenBSD, NetBSD). `sin_len` must be 0 or the structure's size. Ports, flow
info and addresses are read in network order, the IPv6 scope id in host order.
IPv6 addresses are printed in RFC 5952 form (`2001:db8::1`, `::ffff:10.0.0.5`).
A family value alone is weak evidence (`02 00` is common in any data), so
after a decoded socket address the command adds a `Note:` line for what speaks
against it: a `sockaddr_in` whose `sin_zero` (bytes 8 to 15) is not zero, port
0, or an IPv4 address in `0.0.0.0/8` or `255.255.255.255`.

```
Bytes at 0x404000: 02 00 11 5c 0a 00 00 05 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
sockaddr_in (16-bit family): AF_INET (2), port 4444, address 10.0.0.5
Read as network-order values:
  port (2 bytes): 512
  IPv4 address (4 bytes): 2.0.17.92
  IPv6 address (16 bytes): 200:115c:a00:5::
```

## Finding socket addresses in data

`Find embedded socket addresses` scans the readable, non-executable segments
(only the bytes that come from the file, not the zero-filled rest) for the
family values of the target's layouts: the 16-bit family in the target's byte
order, and on macOS, iOS and the BSDs (or when the operating system is not
known) the `sin_len` layout. A candidate is listed only when it decodes as a
socket address against which nothing speaks: a `sockaddr_in` needs a zero
`sin_zero`, a port from 1 to 65535 and an IPv4 address outside `0.0.0.0/8`
that is not `255.255.255.255`; a `sockaddr_in6` needs a port from 1 to 65535, a
flow info of 0 and an address other than `::`. The segments are read 1 MiB at
a time. The task shows its progress and can be cancelled; it lists at most
1,000 structures, and when it was cancelled or stopped at that limit, the
result says "at least N" and the log line is a warning. Bytes that cannot be
read (a failed or short read) are not counted as scanned: the result says
"at least N" and how many bytes were not scanned. When the operating system is
not known and a `sin_len` 0 reading overlaps a structure in the target's own
layout one byte later, the latter is listed. The result is written to the log
and, in the user interface, shown as a report.

## Performance

Binary Ninja calls a Python constant renderer for every constant it renders,
holding the GIL. The renderer accepts only 2- and 4-byte integer types (and
typedefs of that width) in its type check, skips 0 (unless the plausibility
filter is off) after one look at the expression around it (a 4-byte 0 stored
to or compared with a structure field, or typed with a built-in `ipv4`
typedef, may be `htonl(INADDR_ANY)`), reads the settings at most once per
second and stops before touching the binary view when no field, typedef or
marked constant can match.
Disable it with `net_order.enabled` if a very large function renders slowly.

## Limitations

- Constants are rendered in High Level IL and its language views (Pseudo C,
  Pseudo Rust...) only, not in disassembly, Low or Medium Level IL, and not in
  the linear view's data variables. Use `Decode network-order data at address`
  for data.
- Only 2- and 4-byte constants are rendered. A merged 8-byte store (family,
  port and address in one `mov`) keeps its plain value.
- Stores through casted pointers (`*(uint32_t*)&var_28 = ...`) are not split
  into members, because High Level IL does not show them as a structure field
  access (see *Merged stores*).
- A field is identified by the name of the structure that directly contains
  it, so a mark on `my_config.port` does not apply to `port` fields of other
  structures nested inside `my_config`.
- `Mark type or field by name...` reads `a.b` as the field `b` of the
  structure `a`. Type names that contain dots themselves (Go's `main.Port`)
  are looked up in the binary first: a dotted name that is a type there is
  marked as that type, and `main.Config.c2_port` is read as the field
  `c2_port` of `main.Config` when `main.Config` is a type there. Any other
  name with more than one dot is rejected.
- Ports and addresses that are computed at run time, or loaded from data, are
  not constants and are not rendered.
- `Find embedded socket addresses` does not look in executable segments, so a
  structure stored in a segment that also holds code (common in older ELF
  files that put `.rodata` in the text segment) is not found; use `Decode
  network-order data at address` there. Structures built at run time are not
  in the file and are not found either.

## Prior art

Several reverse-engineering tools can show a value in another form, including
another byte order, a port or a network address:

- [radare2](https://github.com/radareorg/radare2) (radareorg, LGPL-3.0 for
  most of its code) has immediate-base hints for instructions: `ahi p` shows
  an immediate as `htons(port)` in the disassembly and `ahi i` shows it as an
  IPv4 address.
- [Rizin](https://github.com/rizinorg/rizin) (rizinorg, LGPL-3.0) has the
  same `ahi p` and `ahi i` immediate-base hints.
- [Cutter](https://github.com/rizinorg/cutter) (rizinorg, GPL-3.0), a
  reverse-engineering platform powered by Rizin, offers *Network Port* and
  *IP Address* under *Set base of immediate value to..* in the disassembly
  context menu.
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) (National
  Security Agency, Apache-2.0) lets you choose the byte order of an integer
  data item with its `Endian` setting (*Data > Settings...*).
- [IDA Pro](https://hex-rays.com/ida-pro) (Hex-Rays, commercial) can show
  data items through custom data types and formats registered from its SDK or
  IDAPython (`register_custom_data_format`), for example to display a value
  in another form. A format attached to the standard data types can also be
  applied to instruction operands.
- [Binary Ninja](https://binary.ninja/) (Vector 35, commercial) lets you
  change how a constant is displayed (*Display As*) and provides the public
  ConstantRenderer API that this plugin is built on. Its API repository
  ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api),
  MIT License) includes an example renderer,
  `python/examples/bid64_constant.py`, that selects constants by their typedef
  name.

Network Order Constants applies this kind of display to 2- and 4-byte
constants in Binary Ninja's High Level IL and its language views. It picks the
form from the types involved (the built-in socket and packet-header
structures, the network typedefs, and the fields, typedefs and constants you
mark), follows the target's byte order, and shows a merged store member by
member. Thanks to the authors and maintainers of the projects above.

No code from these projects is used; this implementation follows the public
Binary Ninja API documentation (ConstantRenderer), the C sockets API (`htons`,
`htonl` and `inet_addr` in POSIX `<arpa/inet.h>`), the publicly documented
socket and packet-header structures (POSIX `<netinet/in.h>`, the C library and
Windows SDK documentation) and RFC 5952 for the text form of IPv6 addresses.
This plugin is not affiliated with or endorsed by radare2, Rizin, Cutter,
Ghidra, IDA Pro or Binary Ninja, nor by radareorg, rizinorg, the National
Security Agency, Hex-Rays or Vector 35.

[IOC Harvester](https://github.com/y637F9QQ2x/ioc-harvester) (MIT), another
plugin published from the same GitHub account, has two related commands.
`Decode IPv4 and port at address` shows the 4 bytes at an address as an IPv4
address (in network byte order and byte-swapped) and the leading two bytes as
a network-order port; `Decode integer as IPv4 and port...` shows an integer you
enter as an IPv4 address in both byte orders and a 16-bit value as a port after
`htons`. This plugin's `Decode network-order data at address` also reads IPv6
addresses and `sockaddr_in` and `sockaddr_in6` structures, in both the 16-bit
family layout and the BSD `sin_len` layout.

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
- `core.formatting`: `render` and `render_composite`, which return a
  `Rendering` (typed text pieces) or None.
- `core.engine.decide(value, width, context, marks, options)`: the whole
  decision for one constant.
- `core.sockaddr`: `decode_sockaddr`, `describe_bytes` and `sanity_notes`.
- `core.scan`: `find_sockaddrs`, which finds socket addresses in a block of
  bytes, and `scan_lines`.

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

## Development

The tests run without Binary Ninja: `tests/fake_binaryninja` stands in for the
API calls the plugin makes, and `tests/conftest.py` puts it on `sys.path`.
`tests/test_api_conformance.py` checks that stand-in against the real API:
when a Binary Ninja installation is found (or `BN_INSTALL_DIR` points at one),
it parses the real Python API with `ast` and checks the signatures, property
names, enum values and exports the plugin relies on; without an installation it
is skipped.

| Environment variable | Effect |
| --- | --- |
| `BN_INSTALL_DIR` | Binary Ninja installation directory (the one that contains `python/binaryninja`) for `tests/test_api_conformance.py`. Without it, the test looks in the default install locations and skips when none exists, as on CI. |

No other test reads system binaries, the clock or the network; everything
else runs on bundled synthetic inputs.

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The coverage report covers `net_order/core` and fails below 90%.

## License

Two parts of this repository rely on material that Vector 35 publishes, with
thanks; neither is part of the plugin itself:

- `.github/workflows/release.yml` is the release workflow of
  [Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT
  License), copied unmodified as its header invites. Its notice is in
  `.github/PROVENANCE.md`.
- The stand-in in `tests/fake_binaryninja/` was written for these tests and
  contains no code of Binary Ninja, but it repeats the names, signatures and
  enumeration values of the Binary Ninja Python API
  ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api), MIT
  License, Copyright (c) 2015-2026 Vector 35 Inc) so that the tests can run
  without Binary Ninja. Its notice is in `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).

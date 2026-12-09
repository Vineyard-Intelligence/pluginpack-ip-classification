# IP Classification

A Vineyard plugin pack. Answers **why** an address showed up — internet-wide scanner, C2
infrastructure, crawler, anonymizer, or space that should never be routed. One plugin, **IP Classification**,
which runs on the selected IP Address nodes: select one or many and every field below is filled in.

An address no list names is left untouched: identifying that address is the IP → ASN pack's job
(Team Cymru), and this pack only adds the network of an address it already classified.

Address data is not embedded. The plugin reads one /8 shard per address from
[ip-observation-history](https://github.com/Vineyard-Intelligence/ip-observation-history), which
collects the published lists: [OpenFilters/internet-scanners](https://github.com/OpenFilters/internet-scanners),
[HL-SOC/C2-Tracker](https://github.com/HL-SOC/C2-Tracker), FireHOL, Team Cymru, and vendors that publish
their own crawler or VPN ranges.

## Fields

| Field | Values |
|---|---|
| `ip_scope` | `private`, `loopback`, `cgnat`, `link_local`, `multicast`, `reserved`, `documentation`, `benchmark`, `unallocated` — omitted for ordinary public addresses, which have nothing to report |
| `carrier` | `Mobile Carrier (KT)` `Mobile Carrier (SKT)` `Mobile Carrier (LGU+)` — the Korean carrier whose announced space contains the address (ownership, not behaviour) |
| `shared_runner` | `GitHub Actions` `GitHub Codespaces` — shared CI space: any workflow runs on one, so the address is not the actor's own |
| `asn` / `as_org` / `as_country` | the origin network of the address: `4766` (bare number, as the typepack expects), `Korea Telecom`, `KR` — written only when a list already names the address |
| `as_category` / `as_role` | what kind of network that ASN is: `isp` `hosting` `business` `education_research` `government_admin` / `tier1_transit` `major_transit` `midsize_transit` `access_provider` `content_network` `stub` |
| `scanner` | `Shodan` `Censys` `Tenable` `BinaryEdge` … (28) |
| `crawler` | `Googlebot` `Bingbot` `Applebot` `GPTBot` `ClaudeBot` … |
| `anonymizer` | `NordVPN` `Mullvad` … `Tor exit` `Tor entry` `SOCKS proxy` `iCloud Private Relay` (14) |
| `c2_family` | `cobalt_strike` `sliver` `remcos` … (36) |
| `offensive_agent` | `ARTEX` `CyberStrikeAI` `PentAGI` … (35) |
| `tags` | `scanner` `c2` `crawler` `anonymizer` `bogon` `offensive_agent` |
| `scanner_source`, `crawler_source`, `anonymizer_source`, `c2_source`, `offensive_agent_source` | the feed each value came from, pinned to the commit it was read at |
| `scanner_` / `crawler_` / `anonymizer_` / `c2_` / `offensive_agent_` + `first_seen`, `last_seen` | when the feed first and last listed the address (ISO 8601) |

`scanner`, `crawler` and `anonymizer` hold the source's own title (`Shodan`, `NordVPN`); the tag
behind it is the `*_source` URL. `c2_family` keeps the tag (`cobalt_strike`) because the C2 table is
keyed by it. VPN providers publish their **connection endpoints**, not their egress addresses: the
provider's own API lists entry points, while `pia_ranges` and `protonvpn_ranges` are provider-owned
networks. A C2 hit creates a Tool or Malware node and links it with a `used as C2` edge; an exposed
agent console creates a Tool node linked `runs`.

## Build

```bash
npm run build         # bundle + manifest
npm run test          # 30 tests
npm run serve         # dev server on 8787
```

The bundle is about 30 KiB — no address data is in this repository at all. `src/dataset.json` is the
hand-maintained C2 family table. A run reads `index.json` (19 KiB, once) plus one shard per distinct
/8 (about 2 KiB). **IPv4 only.**

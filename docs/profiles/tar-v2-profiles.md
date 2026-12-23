# TAR v2 compatibility profiles

> Status: supported Alpha.21 in-process preview (`#37`, `#42`). These v2 profiles extend the frozen v1 TAR profiles explicitly without altering v1 profile digests, canonical bytes, or acceptance rules. Authenticated worker execution remains refused without fallback until a later semantic record supports TAR evidence.

The TAR v1 profiles (`tar-ustar`, `tar-pax`, `tar-gnu-longname`, and their `tar-gzip-*` compositions) remain frozen and immutable. The v2 sibling profiles add unambiguous producer compatibility for package distributions:

1. **Unambiguous leading-zero 7-digit TAR header checksums (`#37`)**: Every TAR v2 parser accepts canonical six-octal checksums followed by NUL and space (`[0-7]{6}\0 `) AND leading-zero seven-octal checksums followed by NUL or space (`0[0-7]{6}(\0| )`), which `git archive`, `npm pack`, `maturin`, and the Rust `tar` crate emit. Because any valid 512-byte header byte sum is at most `130_560` (`0o377000`, six octal digits), the leading `'0'` guarantees a strict one-to-one value equivalence with canonical headers while seven-digit checksums starting with `'1'`..`'7'` stay refused (`tar.checksum`). Every header's exact 512 bytes remain hashed in `header_sha256`.
2. **Recorded-only PAX `mtime` records (`#42`)**: `tar-pax-v2` and `tar-gzip-pax-v2` admit PAX `mtime` records (`[0-9]+(\.[0-9]+)?`, 1 to 32 ASCII bytes, at most once per extension header), raise per-extension record bounds from 2 to 3 (`path`, `size`, `mtime`) and max extension headers from 1,024 to 16,384 (covering large Python sdists built with `setuptools`, `flit_core`, or `pdm-backend`). Admitted `mtime` values are recorded with exact byte ranges and raw bytes in `PaxExtensionEvidence`, excluded from `PaxValueSource` precedence state, and **never applied** to destination files or directories.

All other PAX keywords (`atime`, `ctime`, `uname`, `gname`, `uid`, `gid`, `linkpath`, `charset`, vendor namespaces, sparse metadata), GNU `L`/`K` extensions inside PAX, links, sparse files, devices, base-256 numbers, concatenated archives, and nonzero trailing padding remain refused fail-closed.

## Profile catalog and pinned SHA-256 digests

| Profile ID | Format | Layout encoding | Canonical SHA-256 |
|---|---|---|---|
| `sealr.profile.tar.ustar-portable.v2` | `tar-ustar` (`tar-ustar-v2`) | `sealrTreeV2` | `6b6477df883c78e61da11b42995b4179f0fba98ac3f2526f07e69ab926ce5dc1` |
| `sealr.profile.tar.pax-portable.v2` | `tar-pax` (`tar-pax-v2`) | `sealrTreeV13` | `c69c299195cbacdec5608fefcabca559a84bd1864b3267ae6af33c2ed1cbc49f` |
| `sealr.profile.tar.gnu-longname-portable.v2` | `tar-gnu-longname` (`tar-gnu-longname-v2`) | `sealrTreeV6` | `ae1c470ad216d19a5a9efaf28e94c032347f16e84b9df9f685b218c5f0a3f16c` |
| `sealr.profile.tar-gzip.ustar-portable.v2` | `tar-gzip-ustar` (`tar-gzip-ustar-v2`) | `sealrTreeV4` | `8fc12fc57d5296d5241cde73275823a96f29fd9325ba5b42a86c696d673f0519` |
| `sealr.profile.tar-gzip.pax-portable.v2` | `tar-gzip-pax` (`tar-gzip-pax-v2`) | `sealrTreeV14` | `8bcba62667d99bb94df0eb8794cdd466414f217174acf8b300d8ae6d74a40fd7` |
| `sealr.profile.tar-gzip.gnu-longname-portable.v2` | `tar-gzip-gnu-longname` (`tar-gzip-gnu-longname-v2`) | `sealrTreeV8` | `50fb9abea9be132d351c922a6bb71e050f1d7dcadb381720ba217620958408f4` |

## Identities

- **Layout identity**: `sealr.profile.tar.pax-portable.v2` binds its preimage under `sealrTreeV13` (`sealr.tree.layout.tar-pax.v2`), and `sealr.profile.tar-gzip.pax-portable.v2` binds under `sealrTreeV14` (`sealr.tree.layout.tar-gzip-pax.v2`), tagging `PaxKeyword::Mtime` with discriminant byte `3` so all v1 layout preimages remain untouched. `tar-ustar-v2`, `tar-gzip-ustar-v2`, `tar-gnu-longname-v2`, and `tar-gzip-gnu-longname-v2` preserve `sealrTreeV2`, `sealrTreeV4`, `sealrTreeV6`, and `sealrTreeV8` because every header's complete 512 bytes (including the checksum field spelling) are already hashed into `header_sha256`, while `identities.interpretation` binds the exact v2 profile id and digest.
- **Content identity**: Remains format-neutral `sealrTreeV1` across every v1 and v2 profile and across identical member content regardless of checksum spelling or PAX `mtime` records.
- **Policy authorization**: Each v2 profile authorizes under the same format string and policy version as its v1 counterpart (`v2` for `tar-ustar`, `v4` for `tar-gzip-ustar`, `v5` for `tar-pax`, `v6` for `tar-gnu-longname`, `v7` for `tar-gzip-pax` and `tar-gzip-gnu-longname`), without modifying any policy bytes or digests.

## Non-claims

- Accepting PAX `mtime` in evidence does not enable timestamp restoration, `atime`/`ctime`, metadata-based incremental sync, or general POSIX PAX compatibility.
- Authenticated worker execution (`apply_supervised`) still refuses every TAR v1 and TAR v2 selection with `SupervisionErrorKind::IsolationUnavailable` and no host fallback.

# Published packages

Ladyshell and its CLI are at 0.5.0 on crates.io. Ladyhost is at 0.2.0.
Both Ladybom libraries are at 0.1.2. The Ladybom CLI and Ladyboot remain
at 0.1.0. Match the source tag to the package version when selecting recipes
and documentation.

**Before upgrading Ladyshell**, export pending edits with your existing CLI
and resources. Keep the old lock and state. Version 0.5.0 requires an explicit
`sandbox.mode` and refuses writes to Git LFS paths during publication.
Follow the [upgrade instructions](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/ladyshell-cli.md#upgrading-from-04)
or the [first-run guide](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#first-run).

```sh
cargo install --registry crates-io ladyshell-cli --version 0.5.0 --locked
ladyshell list --json
```

**Before applying Ladyhost setup**, arrange the
[external verifier](https://github.com/f1b0-gh/lady/blob/ladyhost-v0.2.0/crates/ladyhost/README.md#before-you-enable-branch-protection).
The first `init --apply` requires `--ack-external-verifier`. The
[Ladyhost 0.1.1 GitHub release](https://github.com/f1b0-gh/lady/releases/tag/ladyhost-v0.1.1)
identifies source at `a588b538159b` and has no corresponding crates.io archive.

| Package | Source | SHA-256 of the .crate archive |
| --- | --- | --- |
| [ladyshell-cli 0.5.0](https://crates.io/crates/ladyshell-cli/0.5.0) | [ladyshell-v0.5.0](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.5.0) | [`6658d4587385e2028aa3b9916f80be0ccf89602f7d15a9c9ec2bb6cfe364150b`](https://crates.io/api/v1/crates/ladyshell-cli/0.5.0) |
| [ladyshell 0.5.0](https://crates.io/crates/ladyshell/0.5.0) | [ladyshell-v0.5.0](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.5.0) | [`e0a78b96379f29cfa819d4aea811dfdc5cd830ce962d6222d89c32adb4f8a9b8`](https://crates.io/api/v1/crates/ladyshell/0.5.0) |
| [ladyhost 0.2.0](https://crates.io/crates/ladyhost/0.2.0) | [ladyhost-v0.2.0](https://github.com/f1b0-gh/lady/tree/ladyhost-v0.2.0) | [`732ff658da4e63b1637390b77fbcc3b714bb17a631293b81e1c8fdc5180871b8`](https://crates.io/api/v1/crates/ladyhost/0.2.0) |
| [ladyshell-cli 0.4.0](https://crates.io/crates/ladyshell-cli/0.4.0) | [ladyshell-v0.4.0](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.4.0) | [`4d705310a57fbcbe56310cc5ae64cdf72bdcf07cc420e1fae94e450ab4b93810`](https://crates.io/api/v1/crates/ladyshell-cli/0.4.0) |
| [ladyshell 0.4.0](https://crates.io/crates/ladyshell/0.4.0) | [ladyshell-v0.4.0](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.4.0) | [`d3315c4b5505710a1c7916258756a68321b2fef1aeb3e4550d71f5c12854a49f`](https://crates.io/api/v1/crates/ladyshell/0.4.0) |
| [ladyshell-cli 0.3.1](https://crates.io/crates/ladyshell-cli/0.3.1) | [ladyshell-v0.3.1](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.3.1) | [`680d6c70b54781337802755f1dff5677214b00ef74457e659c60ae179819f3c9`](https://crates.io/api/v1/crates/ladyshell-cli/0.3.1) |
| [ladyshell 0.3.1](https://crates.io/crates/ladyshell/0.3.1) | [ladyshell-v0.3.1](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.3.1) | [`1171b08ffdccc68ff8c7f6e0f75f9003b4198e5729892040adbecd3f52415965`](https://crates.io/api/v1/crates/ladyshell/0.3.1) |
| [ladyshell-cli 0.3.0](https://crates.io/crates/ladyshell-cli/0.3.0) | [ladyshell-v0.3.0](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.3.0) | [`cb6f2b0e610a0c43bc17ee90a2e07780b7482ac769d4c5ccfb4a3d8c56d8b03a`](https://crates.io/api/v1/crates/ladyshell-cli/0.3.0) |
| [ladyshell 0.3.0](https://crates.io/crates/ladyshell/0.3.0) | [ladyshell-v0.3.0](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.3.0) | [`6b632c3d83dca68f3524307cc0738456655ba533dbe3042e03fa4b4935303b52`](https://crates.io/api/v1/crates/ladyshell/0.3.0) |
| [ladybom 0.1.2](https://crates.io/crates/ladybom/0.1.2) | [ladybom-v0.1.2](https://github.com/f1b0-gh/lady/tree/ladybom-v0.1.2) | [`671feb5a3be6bf34b90a14dd4bfe882cdf5ca8394f280884c9b5684f7dd6fc20`](https://crates.io/api/v1/crates/ladybom/0.1.2) |
| [ladybom-graph 0.1.2](https://crates.io/crates/ladybom-graph/0.1.2) | [ladybom-v0.1.2](https://github.com/f1b0-gh/lady/tree/ladybom-v0.1.2) | [`47d9fe7acdd613a30374324db569ef228ad65cfba85cfea56334328f4084565e`](https://crates.io/api/v1/crates/ladybom-graph/0.1.2) |
| [ladyshell-cli 0.2.0](https://crates.io/crates/ladyshell-cli/0.2.0) | [ladyshell-v0.2.0](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.2.0) | [`004f8ba31215c4eb97aa455961d9f9f52980bed637c9b4f6c57b7e98fb3c8217`](https://crates.io/api/v1/crates/ladyshell-cli/0.2.0) |
| [ladyshell 0.2.0](https://crates.io/crates/ladyshell/0.2.0) | [ladyshell-v0.2.0](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.2.0) | [`17ad072f1c90c131fc7ce2dd9509f87610d44237d7fd1e7dcbfe91ee1c8f028d`](https://crates.io/api/v1/crates/ladyshell/0.2.0) |
| [ladybom 0.1.0](https://crates.io/crates/ladybom/0.1.0) | [ladybom-v0.1.0](https://github.com/f1b0-gh/lady/tree/ladybom-v0.1.0) | [`90d11351c9c0c711cc7e2d20be42fe9860f9aa0d141743520e12f941ef4a629c`](https://crates.io/api/v1/crates/ladybom/0.1.0) |
| [ladybom-cli 0.1.0](https://crates.io/crates/ladybom-cli/0.1.0) | [ladybom-v0.1.0](https://github.com/f1b0-gh/lady/tree/ladybom-v0.1.0) | [`37bdbcec7cff29293a477156bd6f081b6db2dfa24b6160d6471a840a46644fad`](https://crates.io/api/v1/crates/ladybom-cli/0.1.0) |
| [ladybom-graph 0.1.0](https://crates.io/crates/ladybom-graph/0.1.0) | [ladybom-v0.1.0](https://github.com/f1b0-gh/lady/tree/ladybom-v0.1.0) | [`a671f3961189899f1757b4709a7268d8bef95fe479044def0e56abefa5f79aa6`](https://crates.io/api/v1/crates/ladybom-graph/0.1.0) |
| [ladyboot 0.1.0](https://crates.io/crates/ladyboot/0.1.0) | [ladyboot-v0.1.0](https://github.com/f1b0-gh/lady/tree/ladyboot-v0.1.0) | [`98906c1e91d4c17d62916a8a343c7bb3c9ed119511abe3e0e8730a26e3ef4c95`](https://crates.io/api/v1/crates/ladyboot/0.1.0) |
| [ladyhost 0.1.0](https://crates.io/crates/ladyhost/0.1.0) | [ladyhost-v0.1.0](https://github.com/f1b0-gh/lady/tree/ladyhost-v0.1.0) | [`d254d511a333cbf40e298ee2fcf9906001da0cac4c109541274acb4f5d698250`](https://crates.io/api/v1/crates/ladyhost/0.1.0) |

To verify a download, hash the compressed archive with `sha256sum`. The crates.io version record links to the archive and gives its SHA-256. The packaged `.cargo_vcs_info.json` identifies the source commit.

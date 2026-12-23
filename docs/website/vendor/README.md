# Vendored files of the documentation site

`mermaid-11.17.2.min.js` is `dist/mermaid.min.js` of the npm package
[mermaid](https://www.npmjs.com/package/mermaid) 11.17.2, unchanged. Its
license is in `mermaid-LICENSE` (MIT). `docs/website/build.py` checks it
against `SHA256SUMS` before every build and copies it once to the root of
the site, where `docs/website/mermaid-init.js` loads it on pages that have
a diagram. No page loads Mermaid from a CDN.

To update it:

1. Download the package and check it against the registry's integrity value:

   ```sh
   v=11.17.2
   curl -fsSLO "https://registry.npmjs.org/mermaid/-/mermaid-$v.tgz"
   npm view "mermaid@$v" dist.integrity
   echo "sha512-$(openssl dgst -sha512 -binary "mermaid-$v.tgz" | base64 -w0)"
   ```

2. Put `package/dist/mermaid.min.js` here as `mermaid-<version>.min.js`,
   replace `package/LICENSE` as `mermaid-LICENSE`, and remove the old file.
3. Run `sha256sum mermaid-<version>.min.js > SHA256SUMS` in this directory.
4. Set `MERMAID` in `docs/website/build.py` to the new file name, and the
   version at the top of this file.
5. Run `python3 -m unittest scripts.tests.test_website_build` and
   `make site-local`, and check the diagrams of `api_sequence` and
   `srv6_bgp` in the light and navy themes with `make site-serve`.

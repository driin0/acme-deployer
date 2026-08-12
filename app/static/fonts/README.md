# Bundled fonts

The UI used to pull DM Sans and JetBrains Mono from Google Fonts on every page
load. They are served from here instead, for two reasons: acme-deployer often
runs on a LAN whose browsers have no route to the internet, and a self-hosted
tool should not make its users' browsers talk to a third party to render a
page. It also makes a `default-src 'self'` Content-Security-Policy possible,
which an external stylesheet ruled out.

| File | Family | Bytes |
|---|---|---|
| `dm-sans-latin.woff2` | DM Sans, variable, `wght` 400–700 | 62,556 |
| `jetbrains-mono-latin.woff2` | JetBrains Mono, variable, `wght` 400–500 | 31,340 |

Both are the **latin** subset, which covers `U+0000–00FF` and so includes every
accented character English and Italian need. `latin-ext` is not bundled: it
would roughly double the weight to serve Central European and Turkish glyphs
that the interface has no strings for. Add it if the UI is ever translated into
a language that needs it.

Both are variable fonts, so one file per family covers every weight the
stylesheet asks for. `@font-face` in `style.css` declares the ranges rather
than discrete weights, which is why `font-weight: 450` renders as a true 450
rather than snapping to the nearest cut.

## Licence

Both families are under the SIL Open Font License 1.1, which permits
redistribution and requires the licence to travel with the font — hence
`OFL-DM-Sans.txt` and `OFL-JetBrains-Mono.txt` next to them. Neither is covered
by the AGPL that governs the rest of this repository.

- DM Sans — Copyright 2014 The DM Sans Project Authors,
  <https://github.com/googlefonts/dm-fonts>
- JetBrains Mono — Copyright 2020 The JetBrains Mono Project Authors,
  <https://github.com/JetBrains/JetBrainsMono>

## Refreshing them

The files came from the Google Fonts CSS API, which serves the subset woff2 the
browser would have downloaded anyway. To pick up a new upstream version, ask
the API for the same families with a modern browser User-Agent, and take the
URLs under the `/* latin */` comments:

```sh
curl -H 'User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
  AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36' \
  'https://fonts.googleapis.com/css2?family=DM+Sans:opsz,wght@9..40,400;9..40,500;9..40,600;9..40,700&family=JetBrains+Mono:wght@400;500&display=swap'
```

Without that header the API returns TTF for legacy browsers, roughly four times
the size. The version in the URL path (`dmsans/v17`, `jetbrainsmono/v24` at the
time of writing) is how you tell whether anything actually changed.

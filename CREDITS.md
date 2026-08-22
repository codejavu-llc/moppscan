# Credits

MoppScan is an original tool, but its detection model and corpora were
informed by studying these excellent public research projects. Huge thanks
to their authors.

| Project | Author | Ideas adopted |
|---|---|---|
| [DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader) | PortSwigger | Canary-style prototype checks, gadget property bruteforce, sink tagging. |
| [Server-side prototype pollution](https://portswigger.net/research/server-side-prototype-pollution) | PortSwigger (Gareth Heyes) | Safe differential oracles (`status`, `json spaces`, `exposedHeaders`) and the reset-after-probe rule. |
| [client-side-prototype-pollution](https://github.com/BlackFan/client-side-prototype-pollution) | BlackFan | Client-side gadget corpus, source parsers, payload notations. |
| [Prototype pollution research](https://portswigger.net/web-security/prototype-pollution) | PortSwigger Academy | Hash/query/vector taxonomy and gadget chaining model. |
| [Silent Spring](https://www.usenix.org/conference/usenixsecurity23/presentation/shcherbakov) | Shcherbakov, Balliu, Staicu | Multi-stage server-side analysis, universal gadgets, and benchmark discipline. |
| [Dasty](https://arxiv.org/abs/2311.03919) | Hohlfeld et al. | Dynamic taint analysis for dependency gadget discovery. |
| [GHunter](https://www.usenix.org/conference/usenixsecurity24/presentation/cornelissen) | Cornelissen, Shcherbakov, Balliu | Systematic JavaScript-runtime gadget discovery. |
| [ProbeTheProto](https://www.ndss-symposium.org/ndss-paper/auto-draft-207/) | Kang et al. | Instrumented-browser client-side measurement. |
| [Follow My Flow / GALA](https://yinzhicao.org/ProbetheProto/FollowMyFlow.pdf) | Kang et al. | Value-guided direct/chained gadget research and consequence validation. |

### Libraries

- [microsoft/playwright-python](https://github.com/microsoft/playwright-python) — headless confirmation
- [encode/httpx](https://github.com/encode/httpx) — async HTTP
- [pallets/click](https://github.com/pallets/click) — CLI framework

If your project should be credited here and isn't, please open an issue.

### Corpus provenance

The packaged JSON files are intended as a curated interoperability database,
not a vendored copy of a referenced project. Entries must record public facts,
affected versions, payload shapes, and primary references. Before the first
artifact release, the catalog is being audited entry by entry; unclear or
insufficiently sourced entries will be independently reproduced, replaced with
primary references, or removed. Contributors must preserve attribution and add
both a positive fixture and negative control.

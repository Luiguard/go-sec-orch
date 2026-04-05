# Example Artifact Structure

This document provides an example of what an artifact "should" and "should not" look like for a production-ready web application project.

---

## Standard Web Application (NPM/Vite/Next.js)

When you run `npm pack` or a build command, the resulting artifact (e.g., zip or tarball) is evaluated.

### ✅ Ideal Production Artifact (PASS)

Only essential runtime files are included.

```text
/dist
  ├── index.html
  ├── favicon.ico
  ├── assets/
  │   ├── index-D8z2L9.js      (Minified, no source mapping comments)
  │   ├── index-B4X1r2.css     (Minified)
  │   └── logo-C9yP3.svg
  ├── server/
  │   └── index.js             (Transpiled server code)
  └── package.json            (Production-only dependencies)
```

### ❌ Dangerous Archive (FAIL)

Contains sensitive or unnecessary development files.

```text
/dist
  ├── index.html
  ├── assets/
  │   ├── index-D8z2L9.js
  │   ├── index-D8z2L9.js.map  (⚠️ Source Map Leak!)
  │   ├── index.ts             (⚠️ Original Source Code!)
  │   └── styles.scss          (⚠️ SASS source)
  ├── .env                     (⚠️ Production or Dev Secrets!)
  ├── .git/                    (⚠️ Full Repository History!)
  ├── tests/                   (⚠️ Unit Tests & Mocks)
  ├── Dockerfile               (Unnecessary dev config)
  └── package.json
```

---

## Container Image (Docker/OCI)

When scanning container layers (Roadmap Phase 5), the orchestrator looks for similar patterns across layer extractions.

### ⚠️ Common Container Issues Detected

1. **Leaked Secrets in Layers**: Secrets added in one layer and deleted in another still exist in the image history.
2. **Development Tools**: `gcc`, `make`, `npm` (if only `node` is needed for runtime), `git`.
3. **Large Blobs**: Unintended log files or temp directories left during the build process.

---

## How to use this for testing

You can create a "bad" artifact manually to verify `go-sec-orch` behavior:

1. Create a folder `test-bad`.
2. Add a file `secret.env` with `API_KEY=AKIA1234567890ABCDEF`.
3. Add a file `app.js.map` with any content.
4. Run:
   ```powershell
   ./go-sec-orch scan --artifact ./test-bad --policy policy.yaml
   ```
5. Observe the **FAIL** status and the findings in the report.

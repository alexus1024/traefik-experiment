# Execution Plan: IPFilter Middleware

## Context

`ipFilter` is a new HTTP middleware specified in `specs/ipfilter/spec.md`.  
It extends `ipAllowList` by adding an explicit deny list and a configurable default action, making it possible to express both allow-only and deny-only policies in a single middleware. The feature spec and acceptance criteria are finalised; this plan covers every file change needed to make the middleware fully operational across all Traefik surfaces.

---

## Step 1 — Core implementation: `pkg/middlewares/ipfilter/ip_filter.go`

**Create new file.** Model closely on `pkg/middlewares/ipallowlist/ip_allowlist.go`.

```go
package ipfilter

const typeName = "IPFilter"

type ipFilter struct {
    next             http.Handler
    allowChecker     *ip.Checker  // nil when AllowList is empty
    denyChecker      *ip.Checker  // nil when DenyList is empty
    strategy         ip.Strategy
    defaultAllow     bool
    rejectStatusCode int
    name             string
}
```

**`New` function must:**
1. Return error if both `AllowList` and `DenyList` are empty.
2. Validate `DefaultAction` if provided (`"allow"`/`"deny"`); infer otherwise (AllowList set → default deny; DenyList-only → default allow).
3. Validate `RejectStatusCode` — default to 403; reject unknown codes.
4. Build `allowChecker` and `denyChecker` via `ip.NewChecker(...)`.
5. Resolve `ip.Strategy` via `config.IPStrategy.Get()` (nil-safe — returns `RemoteAddrStrategy`).

**`ServeHTTP` decision order:**
1. `clientIP := strategy.GetIP(req)` — empty IP → apply `defaultAllow`.
2. `denyChecker != nil && denyChecker.IsAuthorized(clientIP) == nil` → **reject**.
3. `allowChecker != nil && allowChecker.IsAuthorized(clientIP) == nil` → **allow**.
4. Neither → apply `defaultAllow`.

Reject = `rw.WriteHeader(rejectStatusCode)` + write status text body.  
Call `observability.SetStatusErrorf` on every deny (mirrors ipallowlist).  
Debug-log client IP on every decision.  
Add `GetTracingInformation() (string, string)` returning `(name, typeName)`.

**Reuse from existing code:**
- `ip.NewChecker` — `pkg/ip/checker.go`
- `ip.Strategy` / `(*IPStrategy).Get()` — `pkg/ip/strategy.go` + `pkg/config/dynamic/middlewares.go:494`
- `middlewares.GetLogger` — `pkg/middlewares/middleware.go`
- `observability.SetStatusErrorf` — `pkg/middlewares/observability/`

---

## Step 2 — Unit tests: `pkg/middlewares/ipfilter/ip_filter_test.go`

**Create new file.** Implement all cases from `specs/ipfilter/test-cases.md`:
- `TestNew` — 11 construction validation cases.
- `TestIPFilter_DefaultActionInference` — 3 cases verifying inferred default.
- `TestIPFilter_ServeHTTP` — 16 decision-logic cases (table-driven).
- `TestIPFilter_ServeHTTP_WithIPStrategy` — 7 strategy interaction cases.

Pattern: use `httptest.NewRecorder()` + `http.HandlerFunc(func(...){})` as next handler; assert response status code. Follow the exact table-driven style in `pkg/middlewares/ipallowlist/ip_allowlist_test.go`.

---

## Step 3 — Config type: `pkg/config/dynamic/middlewares.go`

**Two edits:**

**3a.** Add the `IPFilter` struct after `IPAllowList` (after line 554). Must have `// +k8s:deepcopy-gen=true` marker:

```go
// +k8s:deepcopy-gen=true

// IPFilter holds the IP filter middleware configuration.
type IPFilter struct {
    AllowList        []string    `json:"allowList,omitempty" toml:"allowList,omitempty" yaml:"allowList,omitempty" export:"true"`
    DenyList         []string    `json:"denyList,omitempty" toml:"denyList,omitempty" yaml:"denyList,omitempty" export:"true"`
    IPStrategy       *IPStrategy `json:"ipStrategy,omitempty" toml:"ipStrategy,omitempty" yaml:"ipStrategy,omitempty" label:"allowEmpty" file:"allowEmpty" kv:"allowEmpty" export:"true"`
    DefaultAction    string      `json:"defaultAction,omitempty" toml:"defaultAction,omitempty" yaml:"defaultAction,omitempty" export:"true"`
    RejectStatusCode int         `json:"rejectStatusCode,omitempty" toml:"rejectStatusCode,omitempty" yaml:"rejectStatusCode,omitempty" label:"allowEmpty" file:"allowEmpty" kv:"allowEmpty" export:"true"`
}
```

**3b.** Add field to `Middleware` struct after `IPAllowList` (after line 32):

```go
IPFilter *IPFilter `json:"ipFilter,omitempty" toml:"ipFilter,omitempty" yaml:"ipFilter,omitempty" export:"true"`
```

---

## Step 4 — DeepCopy: `pkg/config/dynamic/zz_generated.deepcopy.go`

**Two manual edits** (preferred over running the full code-gen toolchain):

**4a.** Add new `IPFilter` methods (insert near IPAllowList deepcopy methods):

```go
func (in *IPFilter) DeepCopyInto(out *IPFilter) {
    *out = *in
    if in.AllowList != nil {
        in, out := &in.AllowList, &out.AllowList
        *out = make([]string, len(*in))
        copy(*out, *in)
    }
    if in.DenyList != nil {
        in, out := &in.DenyList, &out.DenyList
        *out = make([]string, len(*in))
        copy(*out, *in)
    }
    if in.IPStrategy != nil {
        in, out := &in.IPStrategy, &out.IPStrategy
        *out = new(IPStrategy)
        (*in).DeepCopyInto(*out)
    }
}

func (in *IPFilter) DeepCopy() *IPFilter {
    if in == nil { return nil }
    out := new(IPFilter)
    in.DeepCopyInto(out)
    return out
}
```

**4b.** Inside `func (in *Middleware) DeepCopyInto`, add IPFilter branch (after the IPAllowList branch):

```go
if in.IPFilter != nil {
    in, out := &in.IPFilter, &out.IPFilter
    *out = new(IPFilter)
    (*in).DeepCopyInto(*out)
}
```

---

## Step 5 — Builder wiring: `pkg/server/middleware/middlewares.go`

**5a.** Add import (in the import block):

```go
"github.com/traefik/traefik/v3/pkg/middlewares/ipfilter"
```

**5b.** Add `IPFilter` block in `buildConstructor` after the `IPAllowList` block (after line 263):

```go
// IPFilter
if config.IPFilter != nil {
    if middleware != nil {
        return nil, badConf
    }
    middleware = func(next http.Handler) (http.Handler, error) {
        return ipfilter.New(ctx, next, *config.IPFilter, middlewareName)
    }
}
```

---

## Step 6 — Kubernetes CRD spec: `pkg/provider/kubernetes/crd/traefikio/v1alpha1/middleware.go`

Add `IPFilter` field to `MiddlewareSpec` after `IPAllowList` (after line 37):

```go
IPFilter *dynamic.IPFilter `json:"ipFilter,omitempty"`
```

---

## Step 7 — Kubernetes CRD provider mapping: `pkg/provider/kubernetes/crd/kubernetes.go`

In the `dynamic.Middleware{...}` struct literal (around line 320), add after `IPAllowList`:

```go
IPFilter: middleware.Spec.IPFilter,
```

---

## Step 8 — K8s CRD deepcopy: `pkg/provider/kubernetes/crd/traefikio/v1alpha1/zz_generated.deepcopy.go`

Inside `func (in *MiddlewareSpec) DeepCopyInto`, add IPFilter branch after the IPAllowList branch (around line 929):

```go
if in.IPFilter != nil {
    in, out := &in.IPFilter, &out.IPFilter
    *out = new(dynamic.IPFilter)
    (*in).DeepCopyInto(*out)
}
```

---

## Step 9 — Apply configuration (generated): `pkg/provider/kubernetes/crd/generated/applyconfiguration/traefikio/v1alpha1/middlewarespec.go`

**9a.** Add field to `MiddlewareSpecApplyConfiguration` struct after `IPAllowList`:

```go
IPFilter *dynamic.IPFilter `json:"ipFilter,omitempty"`
```

**9b.** Add builder method:

```go
func (b *MiddlewareSpecApplyConfiguration) WithIPFilter(value dynamic.IPFilter) *MiddlewareSpecApplyConfiguration {
    b.IPFilter = &value
    return b
}
```

---

## Step 10 — Documentation: `docs/content/reference/routing-configuration/http/middlewares/ipfilter.md`

Create user-facing doc. Model on `ipallowlist.md`. Sections:
- One-line description.
- Configuration examples (YAML, TOML, Labels, Kubernetes).
- Configuration options table (all fields, defaults, required/optional).
- Decision logic explanation (deny-beats-allow, default action inference).
- `ipStrategy` section (link to shared ipStrategy docs).

---

## File Change Summary

| Step | File | Action |
|------|------|--------|
| 1 | `pkg/middlewares/ipfilter/ip_filter.go` | Create |
| 2 | `pkg/middlewares/ipfilter/ip_filter_test.go` | Create |
| 3 | `pkg/config/dynamic/middlewares.go` | Edit — add `IPFilter` struct + field on `Middleware` |
| 4 | `pkg/config/dynamic/zz_generated.deepcopy.go` | Edit — add `DeepCopyInto`/`DeepCopy` for `IPFilter`; add branch in `Middleware.DeepCopyInto` |
| 5 | `pkg/server/middleware/middlewares.go` | Edit — add import + `IPFilter` branch in `buildConstructor` |
| 6 | `pkg/provider/kubernetes/crd/traefikio/v1alpha1/middleware.go` | Edit — add `IPFilter` field to `MiddlewareSpec` |
| 7 | `pkg/provider/kubernetes/crd/kubernetes.go` | Edit — add `IPFilter` field in `dynamic.Middleware{}` literal |
| 8 | `pkg/provider/kubernetes/crd/traefikio/v1alpha1/zz_generated.deepcopy.go` | Edit — add `IPFilter` branch in `MiddlewareSpec.DeepCopyInto` |
| 9 | `pkg/provider/kubernetes/crd/generated/applyconfiguration/traefikio/v1alpha1/middlewarespec.go` | Edit — add `IPFilter` field + `WithIPFilter` method |
| 10 | `docs/content/reference/routing-configuration/http/middlewares/ipfilter.md` | Create |

**Total: 10 files — 2 new, 8 edited.**

---

## Verification

```bash
# 1. Compile check — catches import errors, type mismatches, missing fields
go build ./...

# 2. Core middleware unit tests
go test ./pkg/middlewares/ipfilter/...

# 3. Builder wiring tests
go test ./pkg/server/middleware/...

# 4. Config / deepcopy sanity
go test ./pkg/config/dynamic/...

# 5. K8s provider tests
go test ./pkg/provider/kubernetes/crd/...
```

All five commands must pass with zero failures before the feature is considered complete.

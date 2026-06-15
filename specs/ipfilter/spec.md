# IPFilter Middleware — Feature Spec

## Overview

`ipFilter` is a new HTTP middleware that evaluates whether a request should be
allowed or denied based on the client IP address. It supersedes `ipAllowList` by
adding an explicit deny list and a configurable default action, making it possible
to express both "allow only these IPs" and "deny these IPs, let everyone else
through" in a single middleware.

### Relationship to existing middlewares

| Middleware     | Allow list | Deny list | Default action |
|----------------|-----------|-----------|----------------|
| `ipAllowList`  | yes       | —         | deny (hardcoded) |
| `ipFilter`     | optional  | optional  | configurable   |

`ipAllowList` is kept for backwards compatibility. `ipFilter` does not replace it.

---

## Configuration

### Go type (`pkg/config/dynamic/middlewares.go`)

```go
// IPFilter holds the IP filter middleware configuration.
// This middleware accepts or rejects requests based on the client IP.
type IPFilter struct {
    // AllowList is a list of IPs and CIDR ranges that are explicitly allowed.
    // Supports IPv4 and IPv6 addresses and CIDR notation (e.g. "192.168.1.0/24").
    AllowList []string `json:"allowList,omitempty" toml:"allowList,omitempty" yaml:"allowList,omitempty" export:"true"`

    // DenyList is a list of IPs and CIDR ranges that are explicitly denied.
    // DenyList is evaluated before AllowList. A match here always rejects.
    DenyList []string `json:"denyList,omitempty" toml:"denyList,omitempty" yaml:"denyList,omitempty" export:"true"`

    // IPStrategy selects which IP to evaluate when the request has been
    // forwarded through proxies. Reuses the existing ipStrategy config block.
    IPStrategy *IPStrategy `json:"ipStrategy,omitempty" toml:"ipStrategy,omitempty" yaml:"ipStrategy,omitempty" export:"true" label:"allowEmpty" file:"allowEmpty"`

    // DefaultAction is the action taken when the client IP matches neither list.
    // Accepted values: "allow", "deny".
    // Default: "deny" when AllowList is non-empty; "allow" when only DenyList is set.
    DefaultAction string `json:"defaultAction,omitempty" toml:"defaultAction,omitempty" yaml:"defaultAction,omitempty" export:"true"`

    // RejectStatusCode is the HTTP status code returned for denied requests.
    // Must be a valid HTTP status code. Default: 403.
    RejectStatusCode int `json:"rejectStatusCode,omitempty" toml:"rejectStatusCode,omitempty" yaml:"rejectStatusCode,omitempty" export:"true"`
}
```

Add the field to `Middleware` struct (after `IPAllowList`, line ~32):

```go
IPFilter *IPFilter `json:"ipFilter,omitempty" toml:"ipFilter,omitempty" yaml:"ipFilter,omitempty" export:"true"`
```

### Default values (`SetDefaults`)

```go
func (f *IPFilter) SetDefaults() {
    f.RejectStatusCode = http.StatusForbidden // 403
    // DefaultAction is resolved at construction time, not here, because it
    // depends on which lists are populated.
}
```

---

## Decision Logic

Evaluated on every incoming request, in this order:

```
1. Extract clientIP via configured IPStrategy (falls back to RemoteAddr).

2. If clientIP is empty:
     → apply DefaultAction.

3. If DenyList is non-empty AND clientIP matches DenyList:
     → reject (respond with RejectStatusCode, stop chain).

4. If AllowList is non-empty AND clientIP matches AllowList:
     → allow (pass to next handler).

5. Neither list matched (or the matched list was empty):
     → apply DefaultAction.
        "allow"  → pass to next handler.
        "deny"   → reject (respond with RejectStatusCode, stop chain).
```

DenyList always takes precedence over AllowList. An IP present in both lists is
always rejected.

### DefaultAction resolution at construction time

When `DefaultAction` is not set in config, the constructor infers it:

| AllowList set | DenyList set | Inferred DefaultAction |
|---------------|--------------|------------------------|
| yes           | any          | `"deny"`               |
| no            | yes          | `"allow"`              |
| no            | no           | construction error     |

---

## Validation Rules (enforced in `New`)

| Condition                                         | Error                                                         |
|--------------------------------------------------|---------------------------------------------------------------|
| Both `allowList` and `denyList` empty            | `"ipFilter: at least one of allowList or denyList must be set"` |
| `defaultAction` is set to anything other than `"allow"` or `"deny"` | `"ipFilter: invalid defaultAction %q, must be allow or deny"` |
| Any CIDR/IP in either list fails parsing         | `"ipFilter: cannot parse CIDRs %v: %w"`                      |
| `rejectStatusCode` is set but `http.StatusText` returns `""` | `"ipFilter: invalid HTTP status code %d"`                |

---

## Configuration Examples

### Allow only two subnets (equivalent to ipAllowList)

```yaml tab="YAML"
http:
  middlewares:
    private-only:
      ipFilter:
        allowList:
          - "10.0.0.0/8"
          - "192.168.0.0/16"
```

```toml tab="TOML"
[http.middlewares.private-only.ipFilter]
  allowList = ["10.0.0.0/8", "192.168.0.0/16"]
```

### Block a known bad actor, allow everyone else

```yaml tab="YAML"
http:
  middlewares:
    block-bad-actor:
      ipFilter:
        denyList:
          - "203.0.113.42"
          - "198.51.100.0/24"
```

### Allow a range, but carve out an exception within it

```yaml tab="YAML"
http:
  middlewares:
    office-net:
      ipFilter:
        allowList:
          - "10.10.0.0/16"
        denyList:
          - "10.10.99.0/24"   # guest VLAN within the office range
```

### With IP strategy (X-Forwarded-For depth)

```yaml tab="YAML"
http:
  middlewares:
    allow-internal:
      ipFilter:
        allowList:
          - "10.0.0.0/8"
        ipStrategy:
          depth: 2
```

### Kubernetes CRD

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: block-bad-actor
spec:
  ipFilter:
    denyList:
      - "203.0.113.42"
    rejectStatusCode: 429
```

### Docker label

```
traefik.http.middlewares.my-filter.ipfilter.allowlist=10.0.0.0/8,192.168.0.0/16
traefik.http.middlewares.my-filter.ipfilter.denylist=10.0.99.0/24
```

---

## Implementation Files

| Path | Action |
|------|--------|
| `pkg/config/dynamic/middlewares.go` | Add `IPFilter` struct and field on `Middleware` |
| `pkg/middlewares/ipfilter/ip_filter.go` | New package: `ipFilter` struct + `New` + `ServeHTTP` |
| `pkg/middlewares/ipfilter/ip_filter_test.go` | Unit tests (see test-cases.md) |
| `pkg/server/middleware/middlewares.go` | Add `IPFilter` branch in `buildConstructor` |
| `docs/content/reference/routing-configuration/http/middlewares/ipfilter.md` | User-facing documentation |

### Package skeleton (`pkg/middlewares/ipfilter/ip_filter.go`)

```go
package ipfilter

import (
    "context"
    "fmt"
    "net/http"

    "github.com/traefik/traefik/v3/pkg/config/dynamic"
    "github.com/traefik/traefik/v3/pkg/ip"
    "github.com/traefik/traefik/v3/pkg/middlewares"
    "github.com/traefik/traefik/v3/pkg/middlewares/observability"
)

const typeName = "IPFilter"

type ipFilter struct {
    next             http.Handler
    allowChecker     *ip.Checker // nil when allowList is empty
    denyChecker      *ip.Checker // nil when denyList is empty
    strategy         ip.Strategy
    defaultAllow     bool
    rejectStatusCode int
    name             string
}

func New(ctx context.Context, next http.Handler, config dynamic.IPFilter, name string) (http.Handler, error) {
    // ... validation, checker construction, strategy resolution
}

func (f *ipFilter) GetTracingInformation() (string, string) { return f.name, typeName }

func (f *ipFilter) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
    // ... decision logic per spec
}
```

### Builder wiring (`pkg/server/middleware/middlewares.go`)

Insert after the `IPAllowList` block (~line 263):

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

## Observability

Follows the same pattern as `ipAllowList`:

- Debug log on every allow/deny decision with the evaluated `clientIP`.
- `observability.SetStatusErrorf` called on deny (wires into tracing span).
- Constructor registered with `observability.WrapMiddleware` via the builder (automatic — no extra code needed in the package itself).

---

## Acceptance Criteria

These are the conditions that must all be true before the feature is considered done.

### AC-1 — Construction: invalid config is rejected

- [ ] Creating `ipFilter` with both `allowList` and `denyList` empty returns an error.
- [ ] Creating `ipFilter` with a malformed CIDR in either list returns an error.
- [ ] Creating `ipFilter` with an invalid `rejectStatusCode` (e.g. 999) returns an error.
- [ ] Creating `ipFilter` with an invalid `defaultAction` value returns an error.
- [ ] All other valid configurations construct without error.

### AC-2 — Allow list enforcement

- [ ] A request from an IP inside `allowList` receives a 2xx response from the backend.
- [ ] A request from an IP outside `allowList` (with no `denyList` set) receives `rejectStatusCode` (default 403).
- [ ] Both IPv4 and IPv6 addresses are matched correctly against CIDR ranges.

### AC-3 — Deny list enforcement

- [ ] A request from an IP inside `denyList` receives `rejectStatusCode`.
- [ ] A request from an IP outside `denyList` (with no `allowList` set) reaches the backend.

### AC-4 — Deny list beats allow list

- [ ] An IP present in both `denyList` and `allowList` is rejected, not allowed.

### AC-5 — Default action

- [ ] When only `allowList` is set and `defaultAction` is not specified, unmatched IPs are denied.
- [ ] When only `denyList` is set and `defaultAction` is not specified, unmatched IPs are allowed.
- [ ] An explicit `defaultAction: "allow"` overrides the inferred default.
- [ ] An explicit `defaultAction: "deny"` overrides the inferred default.
- [ ] When the resolved client IP is empty (strategy returns ""), `defaultAction` is applied.

### AC-6 — Custom reject status code

- [ ] Setting `rejectStatusCode: 429` causes denied requests to receive HTTP 429.
- [ ] Omitting `rejectStatusCode` causes denied requests to receive HTTP 403.

### AC-7 — IP strategy integration

- [ ] `ipStrategy.depth` selects the correct IP from `X-Forwarded-For`.
- [ ] `ipStrategy.excludedIPs` selects the first non-excluded IP from `X-Forwarded-For`.
- [ ] `ipStrategy.ipv6Subnet` collapses IPv6 addresses to their subnet prefix before matching.
- [ ] When no strategy is configured, `RemoteAddr` is used.

### AC-8 — Builder wiring

- [ ] A dynamic config with `ipFilter` set builds a handler of the correct type.
- [ ] A config with `ipFilter` plus any other middleware type returns the "multi-types not supported" error.
- [ ] Empty-list config errors propagate from `New` through the builder to the router.

### AC-9 — Observability

- [ ] Every allow decision emits a debug log containing the evaluated client IP.
- [ ] Every deny decision emits a debug log containing the evaluated client IP.
- [ ] Every deny decision calls `observability.SetStatusErrorf`.
- [ ] The middleware is wrapped by `observability.WrapMiddleware` in the builder (tracing span created automatically).

### AC-10 — Configuration surface

- [ ] Middleware is configurable via YAML file.
- [ ] Middleware is configurable via TOML file.
- [ ] Middleware is configurable via Docker labels.
- [ ] Middleware is configurable via Kubernetes CRD (`traefik.io/v1alpha1 Middleware`).

---

## Out of scope (not in this iteration)

- Rule ordering / priority beyond deny-beats-allow.
- Per-rule custom response codes or bodies.
- Dynamic list updates without config reload.
- Rate-limit integration triggered by IP match.

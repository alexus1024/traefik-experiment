---
title: "Traefik HTTP Middlewares IPFilter"
description: "Learn how to use IPFilter in HTTP middleware for allowing and denying specific IPs in Traefik Proxy. Read the technical documentation."
---

`ipFilter` accepts or rejects requests based on the client IP. It supports both an allow list and a deny list, with configurable precedence and default action.

## Configuration Examples

### Allow only specific subnets

```yaml tab="Structured (YAML)"
http:
  middlewares:
    private-only:
      ipFilter:
        allowList:
          - "10.0.0.0/8"
          - "192.168.0.0/16"
```

```toml tab="Structured (TOML)"
[http.middlewares.private-only.ipFilter]
  allowList = ["10.0.0.0/8", "192.168.0.0/16"]
```

```yaml tab="Labels"
labels:
  - "traefik.http.middlewares.private-only.ipfilter.allowlist=10.0.0.0/8, 192.168.0.0/16"
```

```yaml tab="Kubernetes"
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: private-only
spec:
  ipFilter:
    allowList:
      - "10.0.0.0/8"
      - "192.168.0.0/16"
```

### Block a known bad actor, allow everyone else

```yaml tab="Structured (YAML)"
http:
  middlewares:
    block-bad-actor:
      ipFilter:
        denyList:
          - "203.0.113.42"
          - "198.51.100.0/24"
```

### Allow a range but carve out an exception within it

```yaml tab="Structured (YAML)"
http:
  middlewares:
    office-net:
      ipFilter:
        allowList:
          - "10.10.0.0/16"
        denyList:
          - "10.10.99.0/24"
```

## Configuration Options

| Field | Description | Default | Required |
|:------|:------------|:--------|:---------|
| `allowList` | List of allowed IPs or CIDR ranges. Supports IPv4 and IPv6. | — | At least one of `allowList` or `denyList` |
| `denyList` | List of denied IPs or CIDR ranges. Evaluated before `allowList`: a match here always rejects. | — | At least one of `allowList` or `denyList` |
| `defaultAction` | Action when no list matches. Accepted values: `"allow"`, `"deny"`. | `"deny"` when `allowList` is set; `"allow"` when only `denyList` is set | No |
| `rejectStatusCode` | HTTP status code returned for denied requests. | `403` | No |
| `ipStrategy.depth` | Depth position in `X-Forwarded-For` to select (from the right). `0` = disabled. | `0` | No |
| `ipStrategy.excludedIPs` | Scan `X-Forwarded-For` and select the first IP not in this list. Ignored when `depth` > 0. | — | No |
| `ipStrategy.ipv6Subnet` | Collapse IPv6 addresses to the first address of the given prefix length before matching. Valid range: 1–128. | — | No |

## Decision Logic

Evaluation order on every request:

1. Extract `clientIP` using the configured `ipStrategy` (falls back to `RemoteAddr`).
2. If `clientIP` is empty → apply `defaultAction`.
3. If `denyList` is set and `clientIP` matches → **reject** with `rejectStatusCode`.
4. If `allowList` is set and `clientIP` matches → **allow** (pass to next handler).
5. Neither list matched → apply `defaultAction`.

`denyList` always takes precedence. An IP present in both lists is always rejected.

## ipStrategy

The `ipStrategy` option defines how Traefik determines the client IP when requests are forwarded through one or more proxies.

If no strategy is configured, the default behavior is to use the remote address of the connection (`RemoteAddr`).

### `ipStrategy.depth`

Selects the IP at position `depth` from the right of the `X-Forwarded-For` header.

- If `depth` is greater than the total number of IPs in `X-Forwarded-For`, the client IP is empty and `defaultAction` is applied.
- If `depth` ≤ 0, this option is ignored.

### `ipStrategy.excludedIPs`

Scans `X-Forwarded-For` from right to left and returns the first IP not in the excluded list.

Ignored when `depth` > 0.

### `ipStrategy.ipv6Subnet`

When the selected IP is IPv6, transforms it into the first address of the subnet it belongs to before matching. Useful for grouping IPv6 addresses into subnets.

Ignored for IPv4 addresses, and ignored when outside the 1–128 range.

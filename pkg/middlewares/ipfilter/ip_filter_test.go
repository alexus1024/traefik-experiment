package ipfilter

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
)

func TestNew(t *testing.T) {
	testCases := []struct {
		desc          string
		config        dynamic.IPFilter
		expectedError bool
	}{
		{
			desc:          "both lists empty",
			config:        dynamic.IPFilter{},
			expectedError: true,
		},
		{
			desc:   "allowList only, valid CIDR",
			config: dynamic.IPFilter{AllowList: []string{"10.0.0.0/8"}},
		},
		{
			desc:   "denyList only, valid IP",
			config: dynamic.IPFilter{DenyList: []string{"192.168.1.1"}},
		},
		{
			desc:   "both lists set, valid",
			config: dynamic.IPFilter{AllowList: []string{"10.0.0.0/8"}, DenyList: []string{"10.0.99.0/24"}},
		},
		{
			desc:          "allowList with invalid CIDR",
			config:        dynamic.IPFilter{AllowList: []string{"not-an-ip"}},
			expectedError: true,
		},
		{
			desc:          "denyList with invalid CIDR",
			config:        dynamic.IPFilter{DenyList: []string{"999.999.999.999"}},
			expectedError: true,
		},
		{
			desc:          "invalid rejectStatusCode",
			config:        dynamic.IPFilter{AllowList: []string{"10.0.0.1"}, RejectStatusCode: 999},
			expectedError: true,
		},
		{
			desc:   "valid rejectStatusCode 429",
			config: dynamic.IPFilter{AllowList: []string{"10.0.0.1"}, RejectStatusCode: 429},
		},
		{
			desc:          "invalid defaultAction",
			config:        dynamic.IPFilter{AllowList: []string{"10.0.0.1"}, DefaultAction: "maybe"},
			expectedError: true,
		},
		{
			desc:   "explicit defaultAction allow",
			config: dynamic.IPFilter{DenyList: []string{"10.0.0.1"}, DefaultAction: "allow"},
		},
		{
			desc:   "explicit defaultAction deny",
			config: dynamic.IPFilter{AllowList: []string{"10.0.0.1"}, DefaultAction: "deny"},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
			handler, err := New(t.Context(), next, test.config, "test")

			if test.expectedError {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.NotNil(t, handler)
			}
		})
	}
}

func TestIPFilter_DefaultActionInference(t *testing.T) {
	testCases := []struct {
		desc                 string
		allowList            []string
		denyList             []string
		remoteAddr           string
		expectedStatus       int
	}{
		{
			desc:           "allowList only -> default deny for unmatched IP",
			allowList:      []string{"10.0.0.1"},
			remoteAddr:     "172.16.0.1:1234",
			expectedStatus: http.StatusForbidden,
		},
		{
			desc:           "denyList only -> default allow for unmatched IP",
			denyList:       []string{"10.0.0.1"},
			remoteAddr:     "172.16.0.1:1234",
			expectedStatus: http.StatusOK,
		},
		{
			desc:           "both set -> default deny for unmatched IP",
			allowList:      []string{"10.0.0.1"},
			denyList:       []string{"10.0.0.2"},
			remoteAddr:     "172.16.0.1:1234",
			expectedStatus: http.StatusForbidden,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
			handler, err := New(t.Context(), next, dynamic.IPFilter{
				AllowList: test.allowList,
				DenyList:  test.denyList,
			}, "test")
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = test.remoteAddr
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)

			assert.Equal(t, test.expectedStatus, rw.Code)
		})
	}
}

func TestIPFilter_ServeHTTP(t *testing.T) {
	testCases := []struct {
		desc             string
		allowList        []string
		denyList         []string
		defaultAction    string
		rejectStatusCode int
		remoteAddr       string
		expectedStatus   int
	}{
		// Allow list only (default deny)
		{
			desc:           "IP in allowList — allow",
			allowList:      []string{"192.168.1.0/24"},
			remoteAddr:     "192.168.1.5:1234",
			expectedStatus: http.StatusOK,
		},
		{
			desc:           "IP not in allowList — deny",
			allowList:      []string{"192.168.1.0/24"},
			remoteAddr:     "10.0.0.1:1234",
			expectedStatus: http.StatusForbidden,
		},
		{
			desc:           "exact IP match — allow",
			allowList:      []string{"10.10.10.10"},
			remoteAddr:     "10.10.10.10:1234",
			expectedStatus: http.StatusOK,
		},
		{
			desc:           "exact IP no match — deny",
			allowList:      []string{"10.10.10.10"},
			remoteAddr:     "10.10.10.11:1234",
			expectedStatus: http.StatusForbidden,
		},
		{
			desc:           "IPv6 in allowList — allow",
			allowList:      []string{"::1/128"},
			remoteAddr:     "[::1]:1234",
			expectedStatus: http.StatusOK,
		},
		{
			desc:           "IPv6 not in allowList — deny",
			allowList:      []string{"::1/128"},
			remoteAddr:     "[::2]:1234",
			expectedStatus: http.StatusForbidden,
		},
		// Deny list only (default allow)
		{
			desc:           "IP in denyList — deny",
			denyList:       []string{"203.0.113.0/24"},
			remoteAddr:     "203.0.113.5:1234",
			expectedStatus: http.StatusForbidden,
		},
		{
			desc:           "IP not in denyList — allow",
			denyList:       []string{"203.0.113.0/24"},
			remoteAddr:     "10.0.0.1:1234",
			expectedStatus: http.StatusOK,
		},
		// Both lists — deny beats allow
		{
			desc:           "IP in both lists — deny wins",
			allowList:      []string{"10.0.0.0/8"},
			denyList:       []string{"10.0.99.0/24"},
			remoteAddr:     "10.0.99.5:1234",
			expectedStatus: http.StatusForbidden,
		},
		{
			desc:           "IP in allowList only — allow",
			allowList:      []string{"10.0.0.0/8"},
			denyList:       []string{"10.0.99.0/24"},
			remoteAddr:     "10.0.1.1:1234",
			expectedStatus: http.StatusOK,
		},
		{
			desc:           "IP in neither — defaultAction deny",
			allowList:      []string{"10.0.0.0/8"},
			denyList:       []string{"10.0.99.0/24"},
			remoteAddr:     "172.16.0.1:1234",
			expectedStatus: http.StatusForbidden,
		},
		{
			desc:           "IP in neither — defaultAction allow",
			allowList:      []string{"10.0.0.0/8"},
			denyList:       []string{"10.0.99.0/24"},
			defaultAction:  "allow",
			remoteAddr:     "172.16.0.1:1234",
			expectedStatus: http.StatusOK,
		},
		// Custom rejectStatusCode
		{
			desc:             "custom 429 returned on deny",
			denyList:         []string{"10.0.0.1"},
			rejectStatusCode: 429,
			remoteAddr:       "10.0.0.1:1234",
			expectedStatus:   429,
		},
		{
			desc:           "default 403 returned on deny",
			denyList:       []string{"10.0.0.1"},
			remoteAddr:     "10.0.0.1:1234",
			expectedStatus: http.StatusForbidden,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
			handler, err := New(t.Context(), next, dynamic.IPFilter{
				AllowList:        test.allowList,
				DenyList:         test.denyList,
				DefaultAction:    test.defaultAction,
				RejectStatusCode: test.rejectStatusCode,
			}, "test")
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = test.remoteAddr
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)

			assert.Equal(t, test.expectedStatus, rw.Code)
		})
	}
}

func TestIPFilter_ServeHTTP_WithIPStrategy(t *testing.T) {
	testCases := []struct {
		desc           string
		config         dynamic.IPFilter
		xff            string
		remoteAddr     string
		expectedStatus int
	}{
		// Depth strategy
		{
			desc: "depth picks allowed IP",
			config: dynamic.IPFilter{
				AllowList:  []string{"11.0.0.1"},
				IPStrategy: &dynamic.IPStrategy{Depth: 1},
			},
			xff:            "10.0.0.1,11.0.0.1",
			remoteAddr:     "1.2.3.4:1234",
			expectedStatus: http.StatusOK,
		},
		{
			desc: "depth picks disallowed IP",
			config: dynamic.IPFilter{
				AllowList:  []string{"11.0.0.1"},
				IPStrategy: &dynamic.IPStrategy{Depth: 2},
			},
			xff:            "10.0.0.1,11.0.0.1",
			remoteAddr:     "1.2.3.4:1234",
			expectedStatus: http.StatusForbidden,
		},
		{
			desc: "depth exceeds XFF length — empty IP — default deny",
			config: dynamic.IPFilter{
				AllowList:  []string{"10.0.0.1"},
				IPStrategy: &dynamic.IPStrategy{Depth: 5},
			},
			xff:            "10.0.0.1",
			remoteAddr:     "1.2.3.4:1234",
			expectedStatus: http.StatusForbidden,
		},
		// Pool / excludedIPs strategy
		{
			desc: "first non-excluded IP is allowed",
			config: dynamic.IPFilter{
				AllowList:  []string{"10.0.0.1"},
				IPStrategy: &dynamic.IPStrategy{ExcludedIPs: []string{"10.0.0.2"}},
			},
			xff:            "10.0.0.1,10.0.0.2",
			remoteAddr:     "1.2.3.4:1234",
			expectedStatus: http.StatusOK,
		},
		{
			desc: "first non-excluded IP is not allowed",
			config: dynamic.IPFilter{
				AllowList:  []string{"10.0.0.1"},
				IPStrategy: &dynamic.IPStrategy{ExcludedIPs: []string{"10.0.0.2"}},
			},
			xff:            "9.9.9.9,10.0.0.2",
			remoteAddr:     "1.2.3.4:1234",
			expectedStatus: http.StatusForbidden,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
			handler, err := New(t.Context(), next, test.config, "test")
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = test.remoteAddr
			if test.xff != "" {
				req.Header.Set("X-Forwarded-For", test.xff)
			}
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)

			assert.Equal(t, test.expectedStatus, rw.Code)
		})
	}
}

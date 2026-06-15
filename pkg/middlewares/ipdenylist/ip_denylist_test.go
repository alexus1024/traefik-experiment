package ipdenylist

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
)

func TestNewIPDenyLister(t *testing.T) {
	testCases := []struct {
		desc          string
		denyList      dynamic.IPDenyList
		expectedError bool
	}{
		{
			desc: "invalid IP",
			denyList: dynamic.IPDenyList{
				SourceRange: []string{"foo"},
			},
			expectedError: true,
		},
		{
			desc: "valid IP",
			denyList: dynamic.IPDenyList{
				SourceRange: []string{"10.10.10.10"},
			},
		},
		{
			desc: "empty sourceRange",
			denyList: dynamic.IPDenyList{
				SourceRange: []string{},
			},
			expectedError: true,
		},
		{
			desc: "invalid HTTP status code",
			denyList: dynamic.IPDenyList{
				SourceRange:      []string{"10.10.10.10"},
				RejectStatusCode: 600,
			},
			expectedError: true,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
			denyLister, err := New(t.Context(), next, test.denyList, "traefikTest")

			if test.expectedError {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.NotNil(t, denyLister)
			}
		})
	}
}

func TestIPDenyLister_ServeHTTP(t *testing.T) {
	testCases := []struct {
		desc       string
		denyList   dynamic.IPDenyList
		remoteAddr string
		expected   int
	}{
		{
			desc: "denied IP is blocked",
			denyList: dynamic.IPDenyList{
				SourceRange: []string{"20.20.20.20"},
			},
			remoteAddr: "20.20.20.20:1234",
			expected:   403,
		},
		{
			desc: "non-denied IP passes through",
			denyList: dynamic.IPDenyList{
				SourceRange: []string{"20.20.20.20"},
			},
			remoteAddr: "20.20.20.21:1234",
			expected:   200,
		},
		{
			desc: "denied CIDR range blocks IP",
			denyList: dynamic.IPDenyList{
				SourceRange: []string{"20.20.20.0/24"},
			},
			remoteAddr: "20.20.20.50:1234",
			expected:   403,
		},
		{
			desc: "IP outside CIDR range passes through",
			denyList: dynamic.IPDenyList{
				SourceRange: []string{"20.20.20.0/24"},
			},
			remoteAddr: "20.20.21.1:1234",
			expected:   200,
		},
		{
			desc: "denied IP with custom reject status code",
			denyList: dynamic.IPDenyList{
				SourceRange:      []string{"20.20.20.20"},
				RejectStatusCode: 404,
			},
			remoteAddr: "20.20.20.20:1234",
			expected:   404,
		},
		{
			desc: "non-denied IP with custom reject status code passes through",
			denyList: dynamic.IPDenyList{
				SourceRange:      []string{"20.20.20.20"},
				RejectStatusCode: 404,
			},
			remoteAddr: "20.20.20.21:1234",
			expected:   200,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
			denyLister, err := New(t.Context(), next, test.denyList, "traefikTest")
			require.NoError(t, err)

			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "http://10.10.10.10", nil)

			if len(test.remoteAddr) > 0 {
				req.RemoteAddr = test.remoteAddr
			}

			denyLister.ServeHTTP(recorder, req)

			assert.Equal(t, test.expected, recorder.Code)
		})
	}
}

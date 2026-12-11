/*
 * Copyright (C) 2024 Nuts community
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 */

package client

import (
	"bytes"
	"fmt"
	"github.com/nuts-foundation/nuts-node/v6/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"io"
	"net/http"
	"testing"
	"time"
)

func Test_httpClientCache(t *testing.T) {
	httpRequest := &http.Request{
		Method: http.MethodGet,
		URL:    test.MustParseURL("http://example.com"),
	}
	t.Run("does not cache POST requests", func(t *testing.T) {
		client := NewCachingTransport(&stubRoundTripper{
			statusCode: http.StatusOK,
			data:       []byte("Hello, World!"),
			headers: map[string]string{
				"Cache-Control": "public, max-age=3600",
			},
		}, 1000)

		_, err := client.RoundTrip(&http.Request{
			Method: http.MethodPost,
		})

		require.NoError(t, err)
		assert.Equal(t, 0, client.cache.currentSizeBytes)
	})
	t.Run("caches GET request with max-age", func(t *testing.T) {
		requestSink := &stubRoundTripper{
			statusCode: http.StatusCreated,
			data:       []byte("Hello, World!"),
			headers: map[string]string{
				"Cache-Control": "max-age=3600",
			},
		}
		client := NewCachingTransport(requestSink, 1000)

		// Initial fetch
		httpResponse, err := client.RoundTrip(httpRequest)
		require.NoError(t, err)
		assert.Equal(t, http.StatusCreated, httpResponse.StatusCode)
		fetchedResponseData, _ := io.ReadAll(httpResponse.Body)
		assert.Equal(t, "Hello, World!", string(fetchedResponseData))

		// Fetch the response again, should be taken from cache
		httpResponse, err = client.RoundTrip(httpRequest)
		require.NoError(t, err)
		assert.Equal(t, http.StatusCreated, httpResponse.StatusCode)
		cachedResponseData, _ := io.ReadAll(httpResponse.Body)
		assert.Equal(t, "Hello, World!", string(cachedResponseData))

		assert.Equal(t, 13, client.cache.currentSizeBytes)
		assert.Equal(t, 1, requestSink.invocations)
	})
	t.Run("does not cache responses with no-store", func(t *testing.T) {
		client := NewCachingTransport(&stubRoundTripper{
			statusCode: http.StatusOK,
			data:       []byte("Hello, World!"),
			headers: map[string]string{
				"Cache-Control": "nothing",
			},
		}, 1000)

		_, err := client.RoundTrip(httpRequest)
		require.NoError(t, err)
		assert.Equal(t, 0, client.cache.currentSizeBytes)
	})
	t.Run("max-age is too long", func(t *testing.T) {
		requestSink := &stubRoundTripper{
			statusCode: http.StatusOK,
			data:       []byte("Hello, World!"),
			headers: map[string]string{
				"Cache-Control": fmt.Sprintf("max-age=%d", int(time.Hour.Seconds()*24)),
			},
		}
		client := NewCachingTransport(requestSink, 1000)

		_, err := client.RoundTrip(httpRequest)
		require.NoError(t, err)
		assert.LessOrEqual(t, time.Now().Sub(client.cache.head.expirationTime), time.Hour)
	})
	t.Run("2 cache entries with different query parameters", func(t *testing.T) {
		requestSink := &stubRoundTripper{
			statusCode: http.StatusOK,
			headers: map[string]string{
				"Cache-Control": "max-age=3600",
			},
		}
		requestSink.dataFn = func(req *http.Request) []byte {
			return []byte(req.URL.String())
		}
		client := NewCachingTransport(requestSink, 1000)

		// Initial fetch of the resources
		_, err := client.RoundTrip(httpRequest)
		require.NoError(t, err)
		alternativeRequest := &http.Request{
			Method: http.MethodGet,
			URL:    test.MustParseURL("http://example.com?foo=bar"),
		}
		_, err = client.RoundTrip(alternativeRequest)
		require.NoError(t, err)
		assert.Equal(t, 2, requestSink.invocations)

		// Fetch the responses again, should be taken from cache
		response1, _ := client.RoundTrip(httpRequest)
		response1Data, _ := io.ReadAll(response1.Body)
		response2, _ := client.RoundTrip(alternativeRequest)
		response2Data, _ := io.ReadAll(response2.Body)
		assert.Equal(t, 2, requestSink.invocations)
		assert.Equal(t, "http://example.com", string(response1Data))
		assert.Equal(t, "http://example.com?foo=bar", string(response2Data))
	})
	t.Run("prunes cache when full", func(t *testing.T) {
		requestSink := &stubRoundTripper{
			statusCode: http.StatusOK,
			data:       []byte("Hello, World!"),
			headers: map[string]string{
				"Cache-Control": "max-age=3600",
			},
		}
		client := NewCachingTransport(requestSink, 14)
		client.cache.insert(&cacheEntry{
			responseData:   []byte("Hello"),
			requestURL:     test.MustParseURL("http://example.com"),
			expirationTime: time.Now().Add(time.Hour),
		})

		_, err := client.RoundTrip(httpRequest)
		require.NoError(t, err)
		assert.Equal(t, 13, client.cache.currentSizeBytes)
	})
	t.Run("orders entries by expirationTime for optimized pruning", func(t *testing.T) {
		requestSink := &stubRoundTripper{
			statusCode: http.StatusOK,
			data:       []byte("Hello, World!"),
			headers: map[string]string{
				"Cache-Control": "max-age=3600",
			},
		}
		client := NewCachingTransport(requestSink, 10000)
		client.cache.insert(&cacheEntry{
			responseData:   []byte("Hello"),
			requestURL:     test.MustParseURL("http://example.com/3"),
			expirationTime: time.Now().Add(time.Hour * 3),
		})
		assert.Equal(t, client.cache.head.requestURL.String(), "http://example.com/3")
		client.cache.insert(&cacheEntry{
			responseData:   []byte("Hello"),
			requestURL:     test.MustParseURL("http://example.com/2"),
			expirationTime: time.Now().Add(time.Hour * 2),
		})
		assert.Equal(t, client.cache.head.requestURL.String(), "http://example.com/2")
		client.cache.insert(&cacheEntry{
			responseData:   []byte("Hello"),
			requestURL:     test.MustParseURL("http://example.com/1"),
			expirationTime: time.Now().Add(time.Hour),
		})
		assert.Equal(t, client.cache.head.requestURL.String(), "http://example.com/1")
	})
	t.Run("entries that exceed max cache size aren't cached", func(t *testing.T) {
		requestSink := &stubRoundTripper{
			statusCode: http.StatusOK,
			data:       []byte("Hello, World!"),
			headers: map[string]string{
				"Cache-Control": "max-age=3600",
			},
		}
		client := NewCachingTransport(requestSink, 5)

		httpResponse, err := client.RoundTrip(httpRequest)
		require.NoError(t, err)
		data, _ := io.ReadAll(httpResponse.Body)
		assert.Equal(t, "Hello, World!", string(data))
		assert.Equal(t, 0, client.cache.currentSizeBytes)
	})
	t.Run("large response body is not fully read for caching", func(t *testing.T) {
		const maxBytes = 100
		responseData := bytes.Repeat([]byte("a"), 10*maxBytes)
		body := &countingReader{reader: bytes.NewReader(responseData)}
		requestSink := &stubRoundTripper{
			statusCode: http.StatusOK,
			body:       body,
			headers: map[string]string{
				"Cache-Control": "max-age=60",
			},
		}
		client := NewCachingTransport(requestSink, maxBytes)

		httpResponse, err := client.RoundTrip(httpRequest)

		require.NoError(t, err)
		assert.LessOrEqual(t, body.bytesRead, maxBytes+1)
		assert.Equal(t, 0, client.cache.currentSizeBytes)
		assert.Nil(t, client.cache.head)
		data, err := io.ReadAll(httpResponse.Body)
		require.NoError(t, err)
		assert.Equal(t, responseData, data)
	})
}

func Test_responseCache_insert(t *testing.T) {
	insertWithTimeout := func(t *testing.T, cache *responseCache, entry *cacheEntry) {
		done := make(chan struct{})
		go func() {
			cache.insert(entry)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("insert did not return")
		}
	}
	t.Run("entry of exactly max size into empty cache", func(t *testing.T) {
		cache := newCache(5)

		insertWithTimeout(t, cache, &cacheEntry{
			responseData:   []byte("Hello"),
			requestURL:     test.MustParseURL("http://example.com"),
			expirationTime: time.Now().Add(time.Hour),
		})

		assert.Equal(t, 5, cache.currentSizeBytes)
		assert.Equal(t, "http://example.com", cache.head.requestURL.String())
	})
	t.Run("entry of exactly max size into non-empty cache", func(t *testing.T) {
		cache := newCache(5)
		cache.insert(&cacheEntry{
			responseData:   []byte("Hi"),
			requestURL:     test.MustParseURL("http://example.com/1"),
			expirationTime: time.Now().Add(time.Hour),
		})

		insertWithTimeout(t, cache, &cacheEntry{
			responseData:   []byte("Hello"),
			requestURL:     test.MustParseURL("http://example.com/2"),
			expirationTime: time.Now().Add(time.Hour),
		})

		assert.Equal(t, 5, cache.currentSizeBytes)
		assert.Equal(t, "http://example.com/2", cache.head.requestURL.String())
		assert.Nil(t, cache.head.next)
	})
	t.Run("keeps all entries, ordered by expiration time", func(t *testing.T) {
		cache := newCache(1000)
		for _, hours := range []int{2, 4, 1, 3} {
			cache.insert(&cacheEntry{
				responseData:   []byte("Hello"),
				requestURL:     test.MustParseURL(fmt.Sprintf("http://example.com/%d", hours)),
				expirationTime: time.Now().Add(time.Duration(hours) * time.Hour),
			})
		}

		var actual []string
		for current := cache.head; current != nil; current = current.next {
			actual = append(actual, current.requestURL.String())
		}
		assert.Equal(t, []string{"http://example.com/1", "http://example.com/2", "http://example.com/3", "http://example.com/4"}, actual)
		assert.Equal(t, 20, cache.currentSizeBytes)
	})
	t.Run("expired entry is removed when another entry was inserted after it", func(t *testing.T) {
		cache := newCache(1000)
		expiredRequest := &http.Request{Method: http.MethodGet, URL: test.MustParseURL("http://example.com/expired")}
		cache.insert(&cacheEntry{
			responseData:   []byte("Hello"),
			requestMethod:  expiredRequest.Method,
			requestURL:     expiredRequest.URL,
			expirationTime: time.Now().Add(-time.Second),
		})
		cache.insert(&cacheEntry{
			responseData:   []byte("Hi"),
			requestMethod:  http.MethodGet,
			requestURL:     test.MustParseURL("http://example.com/valid"),
			expirationTime: time.Now().Add(time.Hour),
		})

		assert.Nil(t, cache.get(expiredRequest))
		assert.Equal(t, 2, cache.currentSizeBytes)
		assert.Len(t, cache.entriesByURL, 1)
	})
	t.Run("does not exceed max size with entries of different sizes", func(t *testing.T) {
		const maxBytes = 50
		cache := newCache(maxBytes)
		for i := 0; i < 200; i++ {
			insertWithTimeout(t, cache, &cacheEntry{
				responseData:   make([]byte, (i*7)%10+1),
				requestURL:     test.MustParseURL(fmt.Sprintf("http://example.com/%d", i)),
				expirationTime: time.Now().Add(time.Hour),
			})

			cachedBytes := 0
			for _, entries := range cache.entriesByURL {
				for _, entry := range entries {
					cachedBytes += len(entry.responseData)
				}
			}
			require.LessOrEqual(t, cachedBytes, maxBytes)
			require.Equal(t, cachedBytes, cache.currentSizeBytes)
		}
	})
}

// countingReader counts the number of bytes read from the underlying reader.
type countingReader struct {
	reader    io.Reader
	bytesRead int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	c.bytesRead += n
	return n, err
}

type stubRoundTripper struct {
	statusCode  int
	data        []byte
	dataFn      func(r *http.Request) []byte
	body        io.Reader
	headers     map[string]string
	invocations int
}

func (s *stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	s.invocations++
	response := &http.Response{
		StatusCode: s.statusCode,
	}
	if s.body != nil {
		response.Body = io.NopCloser(s.body)
	} else if s.dataFn != nil {
		response.Body = io.NopCloser(bytes.NewReader(s.dataFn(req)))
	} else {
		response.Body = io.NopCloser(bytes.NewReader(s.data))
	}
	response.Header = make(http.Header)
	for key, value := range s.headers {
		response.Header.Set(key, value)
	}
	return response, nil
}

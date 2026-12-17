/*
 * Copyright (C) 2026 Nuts community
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

package crypto

import (
	"context"
	"crypto"
	"sync"
)

type keyCacheContextKey struct{}

// keyCache holds the private keys that were loaded while handling a single request.
type keyCache struct {
	mux  sync.Mutex
	keys map[string]crypto.Signer
}

// ContextWithKeyCache returns a context in which a private key is loaded from the key store only once.
// The keys can be garbage collected when the context is no longer in use, so it must not be used for a long-lived context.
func ContextWithKeyCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, keyCacheContextKey{}, &keyCache{})
}

// keyCacheFromContext returns the cache of the context. If there is none it returns nil, which is valid and caches nothing.
func keyCacheFromContext(ctx context.Context) *keyCache {
	cache, _ := ctx.Value(keyCacheContextKey{}).(*keyCache)
	return cache
}

func (c *keyCache) get(kid string) crypto.Signer {
	if c == nil {
		return nil
	}
	c.mux.Lock()
	defer c.mux.Unlock()
	return c.keys[kid]
}

func (c *keyCache) put(kid string, key crypto.Signer) {
	if c == nil {
		return
	}
	c.mux.Lock()
	defer c.mux.Unlock()
	if c.keys == nil {
		c.keys = make(map[string]crypto.Signer)
	}
	c.keys[kid] = key
}

func (c *keyCache) remove(kid string) {
	if c == nil {
		return
	}
	c.mux.Lock()
	defer c.mux.Unlock()
	delete(c.keys, kid)
}

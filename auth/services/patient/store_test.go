/*
 * Copyright (C) 2023 Nuts community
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

package patient

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_memorySessionStore(t *testing.T) {
	session := Session{Contract: "contract"}

	t.Run("a session can be taken once", func(t *testing.T) {
		store := NewMemorySessionStore()
		store.Store("sessionID", session)

		actual, ok := store.Take("sessionID")
		assert.True(t, ok)
		assert.Equal(t, session, actual)

		actual, ok = store.Take("sessionID")
		assert.False(t, ok)
		assert.Empty(t, actual)
	})

	t.Run("other sessions are kept", func(t *testing.T) {
		store := NewMemorySessionStore()
		store.Store("1", session)
		store.Store("2", session)

		store.Take("1")

		_, ok := store.Take("2")
		assert.True(t, ok)
	})

	t.Run("unknown session", func(t *testing.T) {
		_, ok := NewMemorySessionStore().Take("unknown")

		assert.False(t, ok)
	})

	t.Run("only one of several simultaneous calls gets the session", func(t *testing.T) {
		store := NewMemorySessionStore()
		store.Store("sessionID", session)
		var count atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, ok := store.Take("sessionID"); ok {
					count.Add(1)
				}
			}()
		}
		wg.Wait()

		assert.Equal(t, int32(1), count.Load())
	})
}

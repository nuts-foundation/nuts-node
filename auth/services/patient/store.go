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
)

type memorySessionStore struct {
	sessions map[string]*Session
	lock     sync.Mutex
}

func NewMemorySessionStore() SessionStore {
	return &memorySessionStore{
		sessions: make(map[string]*Session),
	}
}

func (s *memorySessionStore) Store(sessionID string, session Session) {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.sessions[sessionID] = &session
}

func (s *memorySessionStore) Take(sessionID string) (Session, bool) {
	s.lock.Lock()
	defer s.lock.Unlock()
	session, ok := s.sessions[sessionID]
	if !ok {
		return Session{}, false
	}
	delete(s.sessions, sessionID)
	return *session, true
}

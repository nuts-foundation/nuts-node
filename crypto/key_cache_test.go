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
	"testing"

	"github.com/nuts-foundation/nuts-node/v6/audit"
	"github.com/nuts-foundation/nuts-node/v6/crypto/storage/spi"
	"github.com/nuts-foundation/nuts-node/v6/crypto/test"
	"github.com/nuts-foundation/nuts-node/v6/storage/orm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestCrypto_getPrivateKey_cache(t *testing.T) {
	setup := func(t *testing.T) (*Crypto, *spi.MockStorage) {
		storage := spi.NewMockStorage(gomock.NewController(t))
		client := &Crypto{backend: storage, db: orm.NewTestDatabase(t)}
		require.NoError(t, client.db.Save(&orm.KeyReference{KID: "kid", KeyName: "name", Version: "1"}).Error)
		return client, storage
	}
	key := test.GenerateECKey()

	t.Run("loaded once per context", func(t *testing.T) {
		client, storage := setup(t)
		storage.EXPECT().GetPrivateKey(gomock.Any(), "name", "1").Return(key, nil).Times(2)
		for range 2 {
			ctx := ContextWithKeyCache(audit.TestContext())
			for range 3 {
				actual, kid, err := client.getPrivateKey(ctx, "kid")
				require.NoError(t, err)
				assert.Equal(t, key, actual)
				assert.Equal(t, "kid", kid)
			}
		}
	})
	t.Run("not cached without a cache in the context", func(t *testing.T) {
		client, storage := setup(t)
		storage.EXPECT().GetPrivateKey(gomock.Any(), "name", "1").Return(key, nil).Times(2)
		for range 2 {
			_, _, err := client.getPrivateKey(audit.TestContext(), "kid")
			require.NoError(t, err)
		}
	})
	t.Run("deleted key is removed", func(t *testing.T) {
		client, storage := setup(t)
		storage.EXPECT().GetPrivateKey(gomock.Any(), "name", "1").Return(key, nil)
		storage.EXPECT().DeletePrivateKey(gomock.Any(), "name").Return(nil)
		ctx := ContextWithKeyCache(audit.TestContext())
		_, _, err := client.getPrivateKey(ctx, "kid")
		require.NoError(t, err)

		require.NoError(t, client.Delete(ctx, "kid"))

		_, _, err = client.getPrivateKey(ctx, "kid")
		assert.ErrorIs(t, err, ErrPrivateKeyNotFound)
	})
}

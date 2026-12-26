package authz

import (
	"fmt"
	"log"
	"sync"
	"time"
)

// policyCache は権限の設定ファイル 1 本ぶんのキャッシュ。cardsCacheTTL で読み直す。
//
// 読めない・壊れているときは、最後に読めた内容を使い続ける。空の内容に置き換えると、
// 書き間違い 1 か所で全利用者の「禁止」と「非表示」が外れるため。ファイルが無いのは正常（空）。
type policyCache[T any] struct {
	name string
	load func() (T, error)

	mu       sync.RWMutex
	doc      T
	loadedAt time.Time
}

func (c *policyCache[T]) get() T {
	c.mu.RLock()
	doc, fresh := c.doc, c.fresh()
	c.mu.RUnlock()
	if fresh {
		return doc
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.fresh() {
		if err := c.reloadLocked(); err != nil {
			log.Printf("authz: %v (keeping the last settings that could be read)", err)
		}
	}
	return c.doc
}

func (c *policyCache[T]) fresh() bool {
	return !c.loadedAt.IsZero() && time.Since(c.loadedAt) < cardsCacheTTL
}

// reloadLocked はファイルを読み直す。失敗しても c.doc は変えず、次に試すのは cardsCacheTTL の後。
func (c *policyCache[T]) reloadLocked() error {
	doc, err := c.load()
	c.loadedAt = time.Now()
	if err != nil {
		return fmt.Errorf("%s を読めません: %w", c.name, err)
	}
	c.doc = doc
	return nil
}

// validate はファイルを読み直し、読めなければエラーを返す。
func (c *policyCache[T]) validate() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reloadLocked()
}

// expire は次の get で読み直させる。最後に読めた内容は残す。
func (c *policyCache[T]) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadedAt = time.Time{}
}

// reset は最後に読めた内容も含めて捨てる。
func (c *policyCache[T]) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero T
	c.doc = zero
	c.loadedAt = time.Time{}
}

// ValidatePolicyFiles は起動時に、権限の設定ファイル 4 本が読めるかを確かめる。
// ファイルが無いのは正常。在るのに読めない・壊れているときはエラーを返す（起動を止めるため）。
// 読めた内容は、実行中にファイルが壊れたときに使い続ける「最後に読めた内容」にもなる。
func ValidatePolicyFiles() error {
	for _, validate := range []func() error{
		actionsTenantsCache.validate,
		actionsUserCache.validate,
		cardsTenantsCache.validate,
		cardsUserCache.validate,
	} {
		if err := validate(); err != nil {
			return fmt.Errorf("%w（操作の禁止とカードの非表示の設定を守るため起動を止めます）", err)
		}
	}
	return nil
}

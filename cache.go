package vtdb

import (
	"container/list"
	"sync"
)

// pageCache is a small LRU of committed pages keyed by page id. Buffers are
// never modified after insertion.
type pageCache struct {
	mu    sync.Mutex
	cap   int
	ll    *list.List
	items map[uint64]*list.Element
}

type cacheEntry struct {
	ptr  uint64
	page []byte
}

func newPageCache(capacity int) *pageCache {
	return &pageCache{cap: capacity, ll: list.New(), items: map[uint64]*list.Element{}}
}

func (c *pageCache) get(ptr uint64) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[ptr]; ok {
		c.ll.MoveToFront(e)
		return e.Value.(*cacheEntry).page, true
	}
	return nil, false
}

func (c *pageCache) put(ptr uint64, page []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[ptr]; ok {
		e.Value.(*cacheEntry).page = page
		c.ll.MoveToFront(e)
		return
	}
	c.items[ptr] = c.ll.PushFront(&cacheEntry{ptr, page})
	if c.ll.Len() > c.cap {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.items, old.Value.(*cacheEntry).ptr)
	}
}

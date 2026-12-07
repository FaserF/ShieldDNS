package main

import (
	"slices"
	"strings"
	"sync/atomic"
	"unsafe"
)

const (
	blockFlagWildcard  uint8 = 1 << 0
	blockFlagImportant uint8 = 1 << 1

	allowFlagWildcard uint8 = 1 << 0
	allowFlagCustom   uint8 = 1 << 1
)

type blockSlot struct {
	hash          uint64
	offset        uint32
	length        uint16
	flags         uint8
	primaryListID uint16
	extraListOff  uint32
	extraListCnt  uint16
}

type allowSlot struct {
	hash          uint64
	offset        uint32
	length        uint16
	flags         uint8
	primaryListID uint16
	extraListOff  uint32
	extraListCnt  uint16
}

// ListCompressionStats holds per-list deduplication and subsumption metrics.
type ListCompressionStats struct {
	RawEntries      int
	UniqueEntries   int
	SubsumedEntries int
	OverlapPercent  float64
}

// BlockEngine is a zero-GC, lock-free compact domain blocklist & allowlist index.
type BlockEngine struct {
	listNames       []string
	arena           []byte
	slots           []blockSlot
	slotMask        uint64
	extraLists      []uint16
	allowListNames  []string
	allowArena      []byte
	allowSlots      []allowSlot
	allowMask       uint64
	allowExtraLists []uint16
	totalBlocked    int64
	rawUnique       int64
	subsumedCount   int64
	ramBytes        int64
	listStats       map[string]ListCompressionStats
}

var activeBlockEngine atomic.Pointer[BlockEngine]

func hashDomainFNV1a(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	if h == 0 {
		return 1
	}
	return h
}

func nextPow2(n int) int {
	p := 16
	for p < n {
		p <<= 1
	}
	return p
}

// BuildBlockEngineFromAttribution compiles a zero-GC BlockEngine from parsed block/allow maps.
func BuildBlockEngineFromAttribution(
	attribution map[string][]string,
	allowAttr map[string][]string,
	allowSet map[string]struct{},
	importantSet map[string]struct{},
	customAllowedSet map[string]struct{},
	autoCompress bool,
) *BlockEngine {
	eng := &BlockEngine{
		listNames:      []string{""}, // 0 = unused
		allowListNames: []string{""},
		listStats:      make(map[string]ListCompressionStats),
	}

	type rawEntry struct {
		lists     []string
		wildcard  bool
		important bool
	}

	merged := make(map[string]*rawEntry, len(attribution))
	rawListCounts := make(map[string]int)

	for rawDom, lists := range attribution {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawDom)), ".")
		isWild := false
		if strings.HasPrefix(d, "*.") {
			isWild = true
			d = strings.TrimPrefix(d, "*.")
		}
		if d == "" || isTrustedInfrastructureDomain(d) {
			continue
		}
		_, isImp := importantSet[rawDom]
		if !isImp {
			_, isImp = importantSet[d]
		}
		ent, ok := merged[d]
		if !ok {
			ent = &rawEntry{wildcard: isWild, important: isImp}
			merged[d] = ent
		} else {
			if isWild {
				ent.wildcard = true
			}
			if isImp {
				ent.important = true
			}
		}
		for _, ln := range lists {
			if ln != "" && !slices.Contains(ent.lists, ln) {
				ent.lists = append(ent.lists, ln)
				rawListCounts[ln]++
			}
		}
	}

	// Ensure built-in test domain is always present
	if ent, ok := merged["shielddns-maleware.test"]; !ok {
		merged["shielddns-maleware.test"] = &rawEntry{
			lists:    []string{"ShieldDNS Built-in Test Domain"},
			wildcard: true,
		}
	} else {
		ent.wildcard = true
	}

	eng.rawUnique = int64(len(merged))

	// Compute per-list unique contribution before subsumption
	uniqueListCounts := make(map[string]int)
	for _, ent := range merged {
		if len(ent.lists) == 1 {
			uniqueListCounts[ent.lists[0]]++
		}
	}

	// Parent-subdomain subsumption pass
	subsumedListCounts := make(map[string]int)
	if autoCompress {
		for d, ent := range merged {
			if d == "shielddns-maleware.test" {
				continue
			}
			rest := d
			isSubsumed := false
			for {
				dot := strings.IndexByte(rest, '.')
				if dot < 0 || dot+1 >= len(rest) {
					break
				}
				parent := rest[dot+1:]
				if pEnt, exists := merged[parent]; exists {
					if pEnt.important || !ent.important {
						isSubsumed = true
						break
					}
				}
				rest = parent
			}
			if isSubsumed {
				eng.subsumedCount++
				for _, ln := range ent.lists {
					subsumedListCounts[ln]++
				}
				delete(merged, d)
			}
		}
	}

	for ln, rawCnt := range rawListCounts {
		uniq := uniqueListCounts[ln]
		overlap := 0.0
		if rawCnt > 0 {
			overlap = float64(rawCnt-uniq) * 100.0 / float64(rawCnt)
		}
		eng.listStats[ln] = ListCompressionStats{
			RawEntries:      rawCnt,
			UniqueEntries:   uniq,
			SubsumedEntries: subsumedListCounts[ln],
			OverlapPercent:  overlap,
		}
	}

	// Build block hash table
	listIDMap := make(map[string]uint16)
	internBlockList := func(name string) uint16 {
		if id, ok := listIDMap[name]; ok {
			return id
		}
		if len(eng.listNames) >= 65535 {
			return 0
		}
		id := uint16(len(eng.listNames))
		eng.listNames = append(eng.listNames, name)
		listIDMap[name] = id
		return id
	}

	slotCap := nextPow2(len(merged)*2 + 16)
	eng.slots = make([]blockSlot, slotCap)
	eng.slotMask = uint64(slotCap - 1)
	eng.totalBlocked = int64(len(merged))

	for d, ent := range merged {
		if len(d) > 65535 {
			continue
		}
		off := uint32(len(eng.arena))
		eng.arena = append(eng.arena, d...)

		var flags uint8
		if ent.wildcard {
			flags |= blockFlagWildcard
		}
		if ent.important {
			flags |= blockFlagImportant
		}

		var primID uint16
		var extraOff uint32
		var extraCnt uint16
		if len(ent.lists) > 0 {
			primID = internBlockList(ent.lists[0])
			if len(ent.lists) > 1 {
				extraOff = uint32(len(eng.extraLists))
				for _, ln := range ent.lists[1:] {
					if id := internBlockList(ln); id != 0 {
						eng.extraLists = append(eng.extraLists, id)
						extraCnt++
					}
				}
			}
		}

		h := hashDomainFNV1a(d)
		idx := h & eng.slotMask
		for eng.slots[idx].hash != 0 {
			idx = (idx + 1) & eng.slotMask
		}
		eng.slots[idx] = blockSlot{
			hash:          h,
			offset:        off,
			length:        uint16(len(d)),
			flags:         flags,
			primaryListID: primID,
			extraListOff:  extraOff,
			extraListCnt:  extraCnt,
		}
	}

	// Build compact allowlist table
	type rawAllow struct {
		lists    []string
		wildcard bool
		custom   bool
	}
	mergedAllow := make(map[string]*rawAllow, len(allowSet)+len(customAllowedSet))
	addAllowItem := func(rawDom string, lists []string, isCustom bool) {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawDom)), ".")
		isWild := false
		if strings.HasPrefix(d, "*.") {
			isWild = true
			d = strings.TrimPrefix(d, "*.")
		}
		if d == "" {
			return
		}
		ent, ok := mergedAllow[d]
		if !ok {
			ent = &rawAllow{wildcard: isWild, custom: isCustom}
			mergedAllow[d] = ent
		} else {
			if isWild {
				ent.wildcard = true
			}
			if isCustom {
				ent.custom = true
			}
		}
		for _, ln := range lists {
			if ln != "" && !slices.Contains(ent.lists, ln) {
				ent.lists = append(ent.lists, ln)
			}
		}
	}
	for d := range allowSet {
		addAllowItem(d, allowAttr[d], false)
	}
	for d := range customAllowedSet {
		addAllowItem(d, []string{"Custom Allowlist"}, true)
	}
	for d, lists := range allowAttr {
		addAllowItem(d, lists, false)
	}

	allowListIDMap := make(map[string]uint16)
	internAllowList := func(name string) uint16 {
		if id, ok := allowListIDMap[name]; ok {
			return id
		}
		if len(eng.allowListNames) >= 65535 {
			return 0
		}
		id := uint16(len(eng.allowListNames))
		eng.allowListNames = append(eng.allowListNames, name)
		allowListIDMap[name] = id
		return id
	}

	allowCap := nextPow2(len(mergedAllow)*2 + 16)
	eng.allowSlots = make([]allowSlot, allowCap)
	eng.allowMask = uint64(allowCap - 1)

	for d, ent := range mergedAllow {
		if len(d) > 65535 {
			continue
		}
		off := uint32(len(eng.allowArena))
		eng.allowArena = append(eng.allowArena, d...)
		var flags uint8
		if ent.wildcard {
			flags |= allowFlagWildcard
		}
		if ent.custom {
			flags |= allowFlagCustom
		}
		var primID uint16
		var extraOff uint32
		var extraCnt uint16
		if len(ent.lists) > 0 {
			primID = internAllowList(ent.lists[0])
			if len(ent.lists) > 1 {
				extraOff = uint32(len(eng.allowExtraLists))
				for _, ln := range ent.lists[1:] {
					if id := internAllowList(ln); id != 0 {
						eng.allowExtraLists = append(eng.allowExtraLists, id)
						extraCnt++
					}
				}
			}
		}
		h := hashDomainFNV1a(d)
		idx := h & eng.allowMask
		for eng.allowSlots[idx].hash != 0 {
			idx = (idx + 1) & eng.allowMask
		}
		eng.allowSlots[idx] = allowSlot{
			hash:          h,
			offset:        off,
			length:        uint16(len(d)),
			flags:         flags,
			primaryListID: primID,
			extraListOff:  extraOff,
			extraListCnt:  extraCnt,
		}
	}

	eng.ramBytes = int64(len(eng.arena)) +
		int64(len(eng.slots))*int64(unsafe.Sizeof(blockSlot{})) +
		int64(len(eng.extraLists))*2 +
		int64(len(eng.allowArena)) +
		int64(len(eng.allowSlots))*int64(unsafe.Sizeof(allowSlot{})) +
		int64(len(eng.allowExtraLists))*2

	return eng
}

func (e *BlockEngine) lookupBlockSlot(domain string) (blockSlot, bool) {
	if e == nil || len(e.slots) == 0 || domain == "" {
		return blockSlot{}, false
	}
	h := hashDomainFNV1a(domain)
	idx := h & e.slotMask
	for {
		s := e.slots[idx]
		if s.hash == 0 {
			return blockSlot{}, false
		}
		if s.hash == h && int(s.length) == len(domain) {
			if string(e.arena[s.offset:s.offset+uint32(s.length)]) == domain {
				return s, true
			}
		}
		idx = (idx + 1) & e.slotMask
	}
}

func (e *BlockEngine) lookupAllowSlot(domain string) (allowSlot, bool) {
	if e == nil || len(e.allowSlots) == 0 || domain == "" {
		return allowSlot{}, false
	}
	h := hashDomainFNV1a(domain)
	idx := h & e.allowMask
	for {
		s := e.allowSlots[idx]
		if s.hash == 0 {
			return allowSlot{}, false
		}
		if s.hash == h && int(s.length) == len(domain) {
			if string(e.allowArena[s.offset:s.offset+uint32(s.length)]) == domain {
				return s, true
			}
		}
		idx = (idx + 1) & e.allowMask
	}
}

func (e *BlockEngine) extractBlockLists(s blockSlot) []string {
	if s.primaryListID == 0 {
		return nil
	}
	res := make([]string, 0, 1+int(s.extraListCnt))
	if int(s.primaryListID) < len(e.listNames) {
		res = append(res, e.listNames[s.primaryListID])
	}
	for i := uint16(0); i < s.extraListCnt; i++ {
		id := e.extraLists[s.extraListOff+uint32(i)]
		if int(id) < len(e.listNames) {
			res = append(res, e.listNames[id])
		}
	}
	return res
}

func (e *BlockEngine) extractAllowLists(s allowSlot) []string {
	if s.primaryListID == 0 {
		return nil
	}
	res := make([]string, 0, 1+int(s.extraListCnt))
	if int(s.primaryListID) < len(e.allowListNames) {
		res = append(res, e.allowListNames[s.primaryListID])
	}
	for i := uint16(0); i < s.extraListCnt; i++ {
		id := e.allowExtraLists[s.extraListOff+uint32(i)]
		if int(id) < len(e.allowListNames) {
			res = append(res, e.allowListNames[id])
		}
	}
	return res
}

// Check evaluates whether domain is blocked, allowed, and returns matching list names.
func (e *BlockEngine) Check(domain string) (blocked bool, lists []string, important bool, allowLists []string) {
	if e == nil {
		return false, nil, false, nil
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" || isTrustedInfrastructureDomain(d) {
		return false, nil, false, nil
	}

	isWWW := strings.HasPrefix(d, "www.")
	var matchedAllow allowSlot
	hasAllow := false
	hasCustomAllow := false

	// Check exact allow
	if as, ok := e.lookupAllowSlot(d); ok {
		matchedAllow = as
		hasAllow = true
		if as.flags&allowFlagCustom != 0 {
			hasCustomAllow = true
		}
	}

	// Walk parent labels for allowlist exceptions
	rest := d
	firstStep := true
	for {
		dot := strings.IndexByte(rest, '.')
		if dot < 0 || dot+1 >= len(rest) {
			break
		}
		parent := rest[dot+1:]
		if as, ok := e.lookupAllowSlot(parent); ok {
			isCustom := as.flags&allowFlagCustom != 0
			isWild := as.flags&allowFlagWildcard != 0
			if isCustom {
				hasCustomAllow = true
				hasAllow = true
				matchedAllow = as
				break
			}
			if !hasAllow && (isWild || (firstStep && isWWW)) {
				hasAllow = true
				matchedAllow = as
			}
		}
		firstStep = false
		rest = parent
	}

	if hasAllow {
		allowLists = e.extractAllowLists(matchedAllow)
	}
	if hasCustomAllow {
		return false, nil, false, allowLists
	}

	// Check exact block and parent wildcard blocks
	var matchedBlock blockSlot
	hasBlock := false
	isImp := false

	if bs, ok := e.lookupBlockSlot(d); ok {
		matchedBlock = bs
		hasBlock = true
		isImp = bs.flags&blockFlagImportant != 0
	} else {
		cur := d
		for {
			dot := strings.IndexByte(cur, '.')
			if dot < 0 || dot+1 >= len(cur) {
				break
			}
			parent := cur[dot+1:]
			if bs, ok := e.lookupBlockSlot(parent); ok {
				matchedBlock = bs
				hasBlock = true
				isImp = bs.flags&blockFlagImportant != 0
				break
			}
			cur = parent
		}
	}

	if !hasBlock {
		return false, nil, false, allowLists
	}
	if hasAllow && !isImp {
		return false, nil, false, allowLists
	}
	return true, e.extractBlockLists(matchedBlock), isImp, allowLists
}

// EngineIsDomainBlocked checks the active BlockEngine, falling back to legacy blockAttribution.
func EngineIsDomainBlocked(domain string) bool {
	if eng := activeBlockEngine.Load(); eng != nil {
		blocked, _, _, _ := eng.Check(domain)
		return blocked
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return false
	}
	blockAttributionLock.RLock()
	defer blockAttributionLock.RUnlock()
	if len(blockAttribution) == 0 {
		return false
	}
	if _, ok := blockAttribution[d]; ok {
		return true
	}
	cur := d
	for {
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		parent := cur[dot+1:]
		if _, ok := blockAttribution[parent]; ok {
			return true
		}
		if _, ok := blockAttribution["*."+parent]; ok {
			return true
		}
		cur = parent
	}
	return false
}

// EngineGetBlockAttribution returns matching blocklist names, blocked state, and $important flag.
func EngineGetBlockAttribution(domain string) ([]string, bool, bool) {
	if eng := activeBlockEngine.Load(); eng != nil {
		blocked, lists, imp, _ := eng.Check(domain)
		return lists, blocked, imp
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	blockAttributionLock.RLock()
	defer blockAttributionLock.RUnlock()
	importantAttributionLock.RLock()
	defer importantAttributionLock.RUnlock()

	if lists, ok := blockAttribution[d]; ok && len(lists) > 0 {
		_, imp := importantAttribution[d]
		return append([]string(nil), lists...), true, imp
	}
	cur := d
	for {
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		parent := cur[dot+1:]
		wc := "*." + parent
		if lists, ok := blockAttribution[wc]; ok && len(lists) > 0 {
			_, imp := importantAttribution[wc]
			return append([]string(nil), lists...), true, imp
		}
		cur = parent
	}
	return nil, false, false
}

// EngineGetAllowAttribution returns matching allowlist names for domain.
func EngineGetAllowAttribution(domain string) []string {
	if eng := activeBlockEngine.Load(); eng != nil {
		_, _, _, allowLists := eng.Check(domain)
		return allowLists
	}
	allowAttributionLock.RLock()
	defer allowAttributionLock.RUnlock()
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if lists, ok := allowAttribution[d]; ok {
		return append([]string(nil), lists...)
	}
	cur := d
	for {
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		parent := cur[dot+1:]
		if lists, ok := allowAttribution[parent]; ok {
			return append([]string(nil), lists...)
		}
		cur = parent
	}
	return nil
}

// EngineBlockedDomainCount returns the active blocked domain count.
func EngineBlockedDomainCount() int64 {
	if eng := activeBlockEngine.Load(); eng != nil {
		return eng.totalBlocked
	}
	blockAttributionLock.RLock()
	n := int64(len(blockAttribution))
	blockAttributionLock.RUnlock()
	return n
}

// EngineRAMBytes returns the in-memory footprint of the active BlockEngine in bytes.
func EngineRAMBytes() int64 {
	if eng := activeBlockEngine.Load(); eng != nil {
		return eng.ramBytes
	}
	return 0
}

// EngineSubsumedCount returns the number of redundant subdomains eliminated by compression.
func EngineSubsumedCount() int64 {
	if eng := activeBlockEngine.Load(); eng != nil {
		return eng.subsumedCount
	}
	return 0
}

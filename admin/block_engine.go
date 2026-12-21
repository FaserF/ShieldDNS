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

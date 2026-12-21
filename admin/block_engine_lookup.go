package main

import "strings"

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

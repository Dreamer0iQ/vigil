package collector

import (
	"math"
	"strconv"
	"strings"
)

// cvss31Roundup implements the FIRST CVSS v3.1 Appendix A Roundup function.
func cvss31Roundup(input float64) float64 {
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return float64((intInput/10000)+1) / 10.0
}

// parseCVSS3Vector computes the FIRST CVSS v3.0 / v3.1 Base Score from a vector string
// such as "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H". Returns 0 for invalid vectors.
func parseCVSS3Vector(vec string) float64 {
	vec = strings.TrimSpace(vec)
	var rest string
	switch {
	case strings.HasPrefix(vec, "CVSS:3.1/"):
		rest = strings.TrimPrefix(vec, "CVSS:3.1/")
	case strings.HasPrefix(vec, "CVSS:3.0/"):
		rest = strings.TrimPrefix(vec, "CVSS:3.0/")
	default:
		return 0.0
	}

	metrics := make(map[string]string, 8)
	for _, part := range strings.Split(rest, "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok || k == "" || v == "" {
			return 0.0
		}
		metrics[k] = v
	}

	var av float64
	switch metrics["AV"] {
	case "N":
		av = 0.85
	case "A":
		av = 0.62
	case "L":
		av = 0.55
	case "P":
		av = 0.2
	default:
		return 0.0
	}

	var ac float64
	switch metrics["AC"] {
	case "L":
		ac = 0.77
	case "H":
		ac = 0.44
	default:
		return 0.0
	}

	var scopeChanged bool
	switch metrics["S"] {
	case "U":
		scopeChanged = false
	case "C":
		scopeChanged = true
	default:
		return 0.0
	}

	var pr float64
	switch metrics["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if scopeChanged {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if scopeChanged {
			pr = 0.50
		} else {
			pr = 0.27
		}
	default:
		return 0.0
	}

	var ui float64
	switch metrics["UI"] {
	case "N":
		ui = 0.85
	case "R":
		ui = 0.62
	default:
		return 0.0
	}

	ciaWeight := func(val string) (float64, bool) {
		switch val {
		case "H":
			return 0.56, true
		case "L":
			return 0.22, true
		case "N":
			return 0.0, true
		default:
			return 0.0, false
		}
	}
	c, okC := ciaWeight(metrics["C"])
	i, okI := ciaWeight(metrics["I"])
	a, okA := ciaWeight(metrics["A"])
	if !okC || !okI || !okA {
		return 0.0
	}

	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if !scopeChanged {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0.0
	}

	exploitability := 8.22 * av * ac * pr * ui
	var raw float64
	if !scopeChanged {
		raw = math.Min(impact+exploitability, 10.0)
	} else {
		raw = math.Min(1.08*(impact+exploitability), 10.0)
	}
	return cvss31Roundup(raw)
}

// parseCVSS4Vector extracts a fallback Base Score estimate from a CVSS:4.0/... vector string
// when no CVSS v3.x or numeric score is available. Returns 0 for invalid or zero-impact vectors.
func parseCVSS4Vector(vec string) float64 {
	vec = strings.TrimSpace(vec)
	if !strings.HasPrefix(vec, "CVSS:4.0/") {
		return 0.0
	}
	rest := strings.TrimPrefix(vec, "CVSS:4.0/")
	metrics := make(map[string]string, 12)
	for _, part := range strings.Split(rest, "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok || k == "" || v == "" {
			return 0.0
		}
		metrics[k] = v
	}

	var av float64
	switch metrics["AV"] {
	case "N":
		av = 0.85
	case "A":
		av = 0.62
	case "L":
		av = 0.55
	case "P":
		av = 0.20
	default:
		return 0.0
	}

	var ac float64
	switch metrics["AC"] {
	case "L":
		ac = 0.77
	case "H":
		ac = 0.44
	default:
		return 0.0
	}

	// Attack Requirements (AT): Present lowers exploitability.
	atFactor := 1.0
	switch metrics["AT"] {
	case "N":
		atFactor = 1.0
	case "P":
		atFactor = 0.78
	default:
		return 0.0
	}

	subsequentImpact := func(val string) (float64, bool) {
		switch val {
		case "H":
			return 0.56, true
		case "L":
			return 0.22, true
		case "N":
			return 0.0, true
		default:
			return 0.0, false
		}
	}
	vc, okVC := subsequentImpact(metrics["VC"])
	vi, okVI := subsequentImpact(metrics["VI"])
	va, okVA := subsequentImpact(metrics["VA"])
	sc, okSC := subsequentImpact(metrics["SC"])
	si, okSI := subsequentImpact(metrics["SI"])
	sa, okSA := subsequentImpact(metrics["SA"])
	if !okVC || !okVI || !okVA || !okSC || !okSI || !okSA {
		return 0.0
	}
	if vc == 0 && vi == 0 && va == 0 && sc == 0 && si == 0 && sa == 0 {
		return 0.0
	}

	scopeChanged := sc > 0 || si > 0 || sa > 0
	var pr float64
	switch metrics["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if scopeChanged {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if scopeChanged {
			pr = 0.50
		} else {
			pr = 0.27
		}
	default:
		return 0.0
	}

	var ui float64
	switch metrics["UI"] {
	case "N":
		ui = 0.85
	case "P":
		ui = 0.68
	case "A":
		ui = 0.58
	default:
		return 0.0
	}

	c := math.Max(vc, sc)
	i := math.Max(vi, si)
	a := math.Max(va, sa)
	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if !scopeChanged {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0.0
	}
	exploitability := 8.22 * av * ac * atFactor * pr * ui
	var raw float64
	if !scopeChanged {
		raw = math.Min(impact+exploitability, 10.0)
	} else {
		raw = math.Min(1.08*(impact+exploitability), 10.0)
	}
	return cvss31Roundup(raw)
}

func parseQualitativeSeverity(label string) float64 {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "critical":
		return 9.0
	case "high":
		return 7.5
	case "medium", "moderate":
		return 5.5
	case "low":
		return 3.0
	case "negligible", "unimportant":
		return 1.0
	default:
		return 0.0
	}
}

func parseOSVCVSS(v osvVuln, isKEV bool) float64 {
	return parseOSVCVSSForPkg(v, PackageRef{}, isKEV)
}

func parseOSVCVSSForPkg(v osvVuln, pkg PackageRef, isKEV bool) float64 {
	bestCVSS := 0.0
	bestCVSS4 := 0.0
	for _, s := range v.Severity {
		score := strings.TrimSpace(s.Score)
		if score == "" {
			continue
		}
		if strings.HasPrefix(score, "CVSS:3.0/") || strings.HasPrefix(score, "CVSS:3.1/") {
			if val := parseCVSS3Vector(score); val > bestCVSS {
				bestCVSS = val
			}
			continue
		}
		if strings.HasPrefix(score, "CVSS:4.0/") {
			if val := parseCVSS4Vector(score); val > bestCVSS4 {
				bestCVSS4 = val
			}
			continue
		}
		if val, err := strconv.ParseFloat(score, 64); err == nil && val > 0 && val <= 10.0 {
			if val > bestCVSS {
				bestCVSS = val
			}
		}
	}
	if bestCVSS > 0 {
		return bestCVSS
	}
	if bestCVSS4 > 0 {
		return bestCVSS4
	}

	for _, s := range v.Severity {
		if val := parseQualitativeSeverity(s.Score); val > 0 {
			return val
		}
	}
	for _, candidate := range []string{
		v.DatabaseSpecific.UbuntuPriority,
		v.DatabaseSpecific.Severity,
		v.EcosystemSpecific.UbuntuPriority,
		v.EcosystemSpecific.Severity,
	} {
		if val := parseQualitativeSeverity(candidate); val > 0 {
			return val
		}
	}

	affScore := func(aff osvAffected) float64 {
		best := 0.0
		for _, candidate := range []string{
			aff.EcosystemSpecific.UbuntuPriority,
			aff.EcosystemSpecific.Urgency,
			aff.EcosystemSpecific.Severity,
			aff.DatabaseSpecific.UbuntuPriority,
			aff.DatabaseSpecific.Severity,
		} {
			if val := parseQualitativeSeverity(candidate); val > best {
				best = val
			}
		}
		return best
	}

	if hostEco := vulnPkgEffectiveEcosystem(pkg); hostEco != "" {
		bestMatched := 0.0
		for _, aff := range v.Affected {
			if aff.Package.Ecosystem != "" && !osvEcosystemMatches(aff.Package.Ecosystem, hostEco) {
				continue
			}
			if val := affScore(aff); val > bestMatched {
				bestMatched = val
			}
		}
		if bestMatched > 0 {
			return bestMatched
		}
	}

	bestAff := 0.0
	for _, aff := range v.Affected {
		if val := affScore(aff); val > bestAff {
			bestAff = val
		}
	}
	if bestAff > 0 {
		return bestAff
	}
	if isKEV {
		return 9.0
	}
	return 0.0
}

func normalizeOSVEcosystem(eco string) string {
	s := strings.ToLower(strings.TrimSpace(eco))
	if strings.HasPrefix(s, "ubuntu:pro:") {
		rest := strings.TrimPrefix(s, "ubuntu:pro:")
		rest = strings.TrimSuffix(rest, ":lts")
		if rest != "" && !strings.Contains(rest, ":") {
			return "ubuntu:pro:" + rest
		}
		return s
	}
	if strings.HasPrefix(s, "ubuntu:") && strings.HasSuffix(s, ":lts") {
		base := strings.TrimSuffix(s, ":lts")
		if strings.Count(base, ":") == 1 {
			return base
		}
	}
	return s
}

func osvEcosystemMatches(affEco, hostEco string) bool {
	a := strings.ToLower(strings.TrimSpace(affEco))
	h := strings.ToLower(strings.TrimSpace(hostEco))
	if a == "" {
		return true
	}
	if h == "" {
		return false
	}
	if a == h {
		return true
	}
	affIsPro := strings.Contains(a, ":pro:") || strings.Contains(a, "esm")
	hostIsPro := strings.Contains(h, ":pro:") || strings.Contains(h, "esm")
	if affIsPro && !hostIsPro {
		return false
	}
	normA := normalizeOSVEcosystem(a)
	normH := normalizeOSVEcosystem(h)
	if normA == normH {
		return true
	}
	// Ubuntu Pro hosts also receive standard Ubuntu updates for the same release.
	if hostIsPro && !affIsPro && strings.HasPrefix(normH, "ubuntu:pro:") {
		baseHost := "ubuntu:" + strings.TrimPrefix(normH, "ubuntu:pro:")
		return normA == baseHost
	}
	return false
}

func osvIsNumericIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSemverTuple(v string) (major, minor, patch int, pre string, ok bool) {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "go")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, "", false
	}
	if !osvIsNumericIdent(parts[0]) || !osvIsNumericIdent(parts[1]) {
		return 0, 0, 0, "", false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, 0, "", false
	}
	min, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, 0, 0, "", false
	}
	pat := 0
	if len(parts) == 3 {
		if !osvIsNumericIdent(parts[2]) {
			return 0, 0, 0, "", false
		}
		pat, err = strconv.Atoi(parts[2])
		if err != nil {
			return 0, 0, 0, "", false
		}
	}
	return maj, min, pat, pre, true
}

// compareSemver implements SemVer 2.0.0 precedence comparison, including
// numeric comparison of dot-separated prerelease identifiers (v1.0.0-rc.10 > v1.0.0-rc.2).
func compareSemver(a, b string) (int, bool) {
	aMaj, aMin, aPat, aPre, okA := parseSemverTuple(a)
	bMaj, bMin, bPat, bPre, okB := parseSemverTuple(b)
	if !okA || !okB {
		return 0, false
	}
	if aMaj != bMaj {
		if aMaj < bMaj {
			return -1, true
		}
		return 1, true
	}
	if aMin != bMin {
		if aMin < bMin {
			return -1, true
		}
		return 1, true
	}
	if aPat != bPat {
		if aPat < bPat {
			return -1, true
		}
		return 1, true
	}
	switch {
	case aPre == bPre:
		return 0, true
	case aPre == "":
		return 1, true // release > prerelease
	case bPre == "":
		return -1, true
	}
	aIDs := strings.Split(aPre, ".")
	bIDs := strings.Split(bPre, ".")
	for i := 0; i < len(aIDs) && i < len(bIDs); i++ {
		ai, bi := aIDs[i], bIDs[i]
		if ai == bi {
			continue
		}
		aNum := osvIsNumericIdent(ai)
		bNum := osvIsNumericIdent(bi)
		switch {
		case aNum && bNum:
			if c := dpkgCompareDecimal(ai, bi); c != 0 {
				return c, true
			}
		case aNum && !bNum:
			return -1, true // SemVer 2.0.0 §11.4.3: numeric < non-numeric
		case !aNum && bNum:
			return 1, true
		default:
			if ai < bi {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case len(aIDs) < len(bIDs):
		return -1, true
	case len(aIDs) > len(bIDs):
		return 1, true
	default:
		return 0, true
	}
}

func firstFixedInAffected(aff osvAffected, pkgVersion string) string {
	return vulnFirstFixedInAffected(aff, pkgVersion, aff.Package.Ecosystem)
}

func vulnFirstFixedInAffected(aff osvAffected, pkgVersion, hostEco string) string {
	pkgVer := strings.TrimSpace(pkgVersion)
	effEco := strings.TrimSpace(aff.Package.Ecosystem)
	if effEco == "" {
		effEco = strings.TrimSpace(hostEco)
	}
	for _, r := range aff.Ranges {
		rType := strings.ToUpper(strings.TrimSpace(r.Type))
		if rType == "GIT" {
			continue
		}
		isSemver := rType == "SEMVER" || (rType == "" && strings.EqualFold(effEco, "Go"))
		if isSemver && pkgVer != "" {
			normPkg := vulnNormalizeGoVersion(pkgVer)
			if _, _, _, _, ok := parseSemverTuple(normPkg); ok {
				curIntro := ""
				inOpenRange := false
				bestFix := ""
				for _, ev := range r.Events {
					if intro := strings.TrimSpace(ev.Introduced); intro != "" {
						curIntro = intro
						inOpenRange = true
						continue
					}
					if fixed := strings.TrimSpace(ev.Fixed); fixed != "" {
						normFixed := vulnNormalizeGoVersion(fixed)
						introOK := curIntro == "" || curIntro == "0"
						if !introOK {
							if cmp, ok := compareSemver(normPkg, vulnNormalizeGoVersion(curIntro)); ok && cmp >= 0 {
								introOK = true
							}
						}
						if introOK {
							if cmp, ok := compareSemver(normPkg, normFixed); ok && cmp < 0 {
								if bestFix == "" {
									bestFix = fixed
								} else if cmp2, ok2 := compareSemver(normFixed, vulnNormalizeGoVersion(bestFix)); ok2 && cmp2 < 0 {
									bestFix = fixed
								}
							}
						}
						curIntro = ""
						inOpenRange = false
						continue
					}
					if last := strings.TrimSpace(ev.LastAffected); last != "" {
						curIntro = ""
						inOpenRange = false
					}
				}
				if bestFix != "" {
					return bestFix
				}
				if inOpenRange {
					// Current branch is affected with no fixed event yet (do not borrow another branch's fix).
					continue
				}
				continue
			}
		}

		// Evaluate ECOSYSTEM ranges (and any range carrying an ecosystem or introduced event)
		// against pkgVersion so fixed <= pkgVersion is never returned as PatchAvailable.
		hasIntro := false
		for _, ev := range r.Events {
			if strings.TrimSpace(ev.Introduced) != "" {
				hasIntro = true
				break
			}
		}
		isEcoRange := rType == "ECOSYSTEM" || (rType == "" && (strings.TrimSpace(aff.Package.Ecosystem) != "" || hasIntro))
		if isEcoRange && pkgVer != "" {
			curIntro := ""
			bestFix := ""
			for _, ev := range r.Events {
				if intro := strings.TrimSpace(ev.Introduced); intro != "" {
					curIntro = intro
					continue
				}
				if fixed := strings.TrimSpace(ev.Fixed); fixed != "" {
					introOK := curIntro == "" || curIntro == "0"
					if !introOK {
						if vulnCompareEcosystemVersion(effEco, pkgVer, curIntro) >= 0 {
							introOK = true
						}
					}
					if introOK && vulnCompareEcosystemVersion(effEco, pkgVer, fixed) < 0 {
						if bestFix == "" || vulnCompareEcosystemVersion(effEco, fixed, bestFix) < 0 {
							bestFix = fixed
						}
					}
					curIntro = ""
					continue
				}
				if last := strings.TrimSpace(ev.LastAffected); last != "" {
					curIntro = ""
				}
			}
			if bestFix != "" {
				return bestFix
			}
			continue
		}

		for _, ev := range r.Events {
			if fixed := strings.TrimSpace(ev.Fixed); fixed != "" {
				return fixed
			}
		}
	}
	return ""
}

func dpkgCompareDecimal(a, b string) int {
	sa := strings.TrimLeft(a, "0")
	sb := strings.TrimLeft(b, "0")
	if len(sa) != len(sb) {
		if len(sa) < len(sb) {
			return -1
		}
		return 1
	}
	if sa < sb {
		return -1
	}
	if sa > sb {
		return 1
	}
	return 0
}

func dpkgSplitEpoch(v string) (string, string) {
	if idx := strings.IndexByte(v, ':'); idx > 0 && osvIsNumericIdent(v[:idx]) {
		return v[:idx], v[idx+1:]
	}
	return "0", v
}

// dpkgCharOrder implements Debian Policy §5.6.12 character sorting:
// '~' (-1) < end-of-string (0) < letters ('A'..'Z', 'a'..'z') < non-letters (byte + 256).
func dpkgCharOrder(c byte) int {
	if c == '~' {
		return -1
	}
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
		return int(c)
	}
	return int(c) + 256
}

// dpkgCompareVerRev implements dpkg's exact verrevcmp algorithm.
func dpkgCompareVerRev(a, b string) int {
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		// Compare non-digit runs using dpkgCharOrder ('~' < end < letters < non-letters).
		for (ia < len(a) && !isDigit(a[ia])) || (ib < len(b) && !isDigit(b[ib])) {
			oa, ob := 0, 0
			if ia < len(a) && !isDigit(a[ia]) {
				oa = dpkgCharOrder(a[ia])
				ia++
			}
			if ib < len(b) && !isDigit(b[ib]) {
				ob = dpkgCharOrder(b[ib])
				ib++
			}
			if oa != ob {
				if oa < ob {
					return -1
				}
				return 1
			}
		}
		// Compare digit runs numerically (ignoring leading zeros).
		for ia < len(a) && a[ia] == '0' {
			ia++
		}
		for ib < len(b) && b[ib] == '0' {
			ib++
		}
		firstDiff := 0
		for ia < len(a) && isDigit(a[ia]) && ib < len(b) && isDigit(b[ib]) {
			if firstDiff == 0 && a[ia] != b[ib] {
				if a[ia] < b[ib] {
					firstDiff = -1
				} else {
					firstDiff = 1
				}
			}
			ia++
			ib++
		}
		if ia < len(a) && isDigit(a[ia]) {
			return 1
		}
		if ib < len(b) && isDigit(b[ib]) {
			return -1
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

// dpkgCompareVersion implements true Debian dpkg [epoch:]upstream[-debian] comparison.
func dpkgCompareVersion(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	epA, restA := dpkgSplitEpoch(a)
	epB, restB := dpkgSplitEpoch(b)
	if c := dpkgCompareDecimal(epA, epB); c != 0 {
		return c
	}
	splitRev := func(s string) (string, string) {
		if idx := strings.LastIndexByte(s, '-'); idx >= 0 {
			return s[:idx], s[idx+1:]
		}
		return s, ""
	}
	upA, revA := splitRev(restA)
	upB, revB := splitRev(restB)
	if c := dpkgCompareVerRev(upA, upB); c != 0 {
		return c
	}
	return dpkgCompareVerRev(revA, revB)
}

// rpmCompareSegment implements RPM's exact rpmvercmp algorithm ('~' < end < '^' < segments,
// numeric segments > alpha segments).
func rpmCompareSegment(a, b string) int {
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	isAlpha := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
	isAlnum := func(c byte) bool { return isDigit(c) || isAlpha(c) }

	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		for ia < len(a) && !isAlnum(a[ia]) && a[ia] != '~' && a[ia] != '^' {
			ia++
		}
		for ib < len(b) && !isAlnum(b[ib]) && b[ib] != '~' && b[ib] != '^' {
			ib++
		}
		// '~' sorts before everything, including end-of-string.
		if (ia < len(a) && a[ia] == '~') || (ib < len(b) && b[ib] == '~') {
			if ia >= len(a) || a[ia] != '~' {
				return 1
			}
			if ib >= len(b) || b[ib] != '~' {
				return -1
			}
			ia++
			ib++
			continue
		}
		// '^' sorts after end-of-string, before any non-caret segment.
		if (ia < len(a) && a[ia] == '^') || (ib < len(b) && b[ib] == '^') {
			if ia >= len(a) {
				return -1
			}
			if ib >= len(b) {
				return 1
			}
			if a[ia] != '^' {
				return 1
			}
			if b[ib] != '^' {
				return -1
			}
			ia++
			ib++
			continue
		}
		if ia >= len(a) || ib >= len(b) {
			break
		}
		da := isDigit(a[ia])
		db := isDigit(b[ib])
		if da != db {
			if da {
				return 1 // numeric > alpha in RPM
			}
			return -1
		}
		if da {
			ja, jb := ia, ib
			for ja < len(a) && isDigit(a[ja]) {
				ja++
			}
			for jb < len(b) && isDigit(b[jb]) {
				jb++
			}
			if c := dpkgCompareDecimal(a[ia:ja], b[ib:jb]); c != 0 {
				return c
			}
			ia, ib = ja, jb
		} else {
			ja, jb := ia, ib
			for ja < len(a) && isAlpha(a[ja]) {
				ja++
			}
			for jb < len(b) && isAlpha(b[jb]) {
				jb++
			}
			if a[ia:ja] != b[ib:jb] {
				if a[ia:ja] < b[ib:jb] {
					return -1
				}
				return 1
			}
			ia, ib = ja, jb
		}
	}
	if ia >= len(a) && ib >= len(b) {
		return 0
	}
	if ia >= len(a) {
		return -1
	}
	return 1
}

// rpmCompareVersion compares RPM [epoch:]version[-release] strings.
func rpmCompareVersion(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	epA, restA := dpkgSplitEpoch(a)
	epB, restB := dpkgSplitEpoch(b)
	if c := dpkgCompareDecimal(epA, epB); c != 0 {
		return c
	}
	splitRel := func(s string) (string, string) {
		if idx := strings.LastIndexByte(s, '-'); idx >= 0 {
			return s[:idx], s[idx+1:]
		}
		return s, ""
	}
	verA, relA := splitRel(restA)
	verB, relB := splitRel(restB)
	if c := rpmCompareSegment(verA, verB); c != 0 {
		return c
	}
	return rpmCompareSegment(relA, relB)
}

func apkSuffixRank(tag string) (int, bool) {
	switch strings.ToLower(tag) {
	case "alpha":
		return -4, true
	case "beta":
		return -3, true
	case "pre":
		return -2, true
	case "rc":
		return -1, true
	case "cvs":
		return 1, true
	case "svn":
		return 2, true
	case "git":
		return 3, true
	case "hg":
		return 4, true
	case "p":
		return 5, true
	default:
		return 0, false
	}
}

// apkCompareVersion compares Alpine APK versions (<ver>[_<suffix><num>]-r<rev>).
func apkCompareVersion(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	splitRev := func(v string) (string, string) {
		if idx := strings.LastIndex(v, "-r"); idx > 0 && osvIsNumericIdent(v[idx+2:]) {
			return v[:idx], v[idx+2:]
		}
		return v, "0"
	}
	splitPre := func(v string) (base string, rank int, num string) {
		if idx := strings.IndexByte(v, '_'); idx > 0 {
			rest := v[idx+1:]
			i := 0
			for i < len(rest) && ((rest[i] >= 'a' && rest[i] <= 'z') || (rest[i] >= 'A' && rest[i] <= 'Z')) {
				i++
			}
			if r, ok := apkSuffixRank(rest[:i]); ok {
				return v[:idx], r, rest[i:]
			}
		}
		return v, 0, ""
	}
	va, ra := splitRev(a)
	vb, rb := splitRev(b)
	ba, rankA, numA := splitPre(va)
	bb, rankB, numB := splitPre(vb)
	if c := dpkgCompareVerRev(ba, bb); c != 0 {
		return c
	}
	if rankA != rankB {
		if rankA < rankB {
			return -1
		}
		return 1
	}
	if numA != numB {
		if c := dpkgCompareVerRev(numA, numB); c != 0 {
			return c
		}
	}
	return dpkgCompareDecimal(ra, rb)
}

// vulnCompareEcosystemVersion dispatches version comparison by ecosystem:
// SemVer 2.0 strictly for Go, RPM EVR for RPM distros, APK for Alpine, and dpkg for Debian/Ubuntu/default.
func vulnCompareEcosystemVersion(ecosystem, a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	switch {
	case eco == "go":
		if cmp, ok := compareSemver(vulnNormalizeGoVersion(a), vulnNormalizeGoVersion(b)); ok {
			return cmp
		}
		return dpkgCompareVersion(a, b)
	case strings.HasPrefix(eco, "red hat") || strings.HasPrefix(eco, "rhel") ||
		strings.HasPrefix(eco, "rocky") || strings.HasPrefix(eco, "alma") ||
		strings.HasPrefix(eco, "fedora") || strings.HasPrefix(eco, "amazon") ||
		strings.HasPrefix(eco, "oracle") || strings.HasPrefix(eco, "opensuse") ||
		strings.HasPrefix(eco, "suse") || strings.HasPrefix(eco, "centos"):
		return rpmCompareVersion(a, b)
	case strings.HasPrefix(eco, "alpine"):
		return apkCompareVersion(a, b)
	default:
		return dpkgCompareVersion(a, b)
	}
}

// comparePkgVersion compares package versions so older/lower versions sort first (-1),
// using true Debian dpkg version ordering (handling epochs, '~' backports, '+deb'/'+' suffixes,
// and numeric runs without SemVer '+' truncation or lexicographic prerelease bugs).
func comparePkgVersion(a, b string) int {
	return dpkgCompareVersion(a, b)
}

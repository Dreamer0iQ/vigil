package collector

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"vigil/internal/core"
	"vigil/internal/execsafe"
)

// detectDPKGEcosystem inspects an os-release file and returns "Ubuntu" or "Debian"
// when identified, or "" when missing/unknown.
func detectDPKGEcosystem(osReleasePath string) string {
	if osReleasePath == "" {
		return ""
	}
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return ""
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "ID=") {
			continue
		}
		id := strings.TrimSpace(strings.TrimPrefix(line, "ID="))
		id = strings.Trim(id, `"'`)
		switch strings.ToLower(id) {
		case "ubuntu":
			return "Ubuntu"
		case "debian":
			return "Debian"
		}
	}
	return ""
}

func isUbuntuLTS(versionID string) bool {
	parts := strings.Split(versionID, ".")
	if len(parts) < 2 {
		return false
	}
	year, err := strconv.Atoi(parts[0])
	if err != nil || year < 6 {
		return false
	}
	if year == 6 && parts[1] == "06" {
		return true
	}
	return year%2 == 0 && parts[1] == "04"
}

// detectDPKGRelease inspects an os-release file and returns the OSV.dev versioned
// ecosystem string (e.g. "Ubuntu:20.04:LTS", "Ubuntu:23.10", "Debian:12") along with
// the raw VERSION_ID. When VERSION_ID is absent, it falls back to "Ubuntu" / "Debian".
func detectDPKGRelease(osReleasePath string) (ecosystem, versionID string) {
	if osReleasePath == "" {
		return "", ""
	}
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return "", ""
	}
	var id, verID, verText, prettyName string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "VERSION_ID":
			verID = v
		case "VERSION":
			verText = v
		case "PRETTY_NAME":
			prettyName = v
		}
	}

	switch id {
	case "ubuntu":
		if verID == "" {
			return "Ubuntu", ""
		}
		rel := verID
		if parts := strings.Split(verID, "."); len(parts) >= 2 {
			rel = parts[0] + "." + parts[1]
		}
		if isUbuntuLTS(rel) || strings.Contains(strings.ToUpper(prettyName), "LTS") || strings.Contains(strings.ToUpper(verText), "LTS") {
			return "Ubuntu:" + rel + ":LTS", verID
		}
		return "Ubuntu:" + rel, verID
	case "debian":
		if verID == "" {
			return "Debian", ""
		}
		major := strings.SplitN(verID, ".", 2)[0]
		if major == "" {
			return "Debian", verID
		}
		return "Debian:" + major, verID
	default:
		return "", ""
	}
}

// detectDPKGEcosystemVersioned returns the release-qualified OSV.dev ecosystem string
// from osReleasePath, falling back to "Ubuntu"/"Debian" when VERSION_ID is missing.
func detectDPKGEcosystemVersioned(osReleasePath string) string {
	eco, _ := detectDPKGRelease(osReleasePath)
	return eco
}

// detectAlpineEcosystem returns the versioned OSV.dev Alpine ecosystem string
// (e.g. "Alpine:v3.20", "Alpine:Edge"), falling back to "Alpine" when VERSION_ID is absent.
func detectAlpineEcosystem(osReleasePath string) string {
	if osReleasePath == "" {
		return "Alpine"
	}
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return "Alpine"
	}
	var id, verID, prettyName string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "VERSION_ID":
			verID = v
		case "PRETTY_NAME":
			prettyName = v
		}
	}
	if id == "alpine" {
		lowerVer := strings.ToLower(verID)
		lowerPretty := strings.ToLower(prettyName)
		if strings.Contains(lowerVer, "_alpha") || strings.Contains(lowerVer, "_beta") ||
			strings.Contains(lowerVer, "edge") || strings.Contains(lowerPretty, "edge") {
			return "Alpine:Edge"
		}
		if verID != "" {
			parts := strings.Split(verID, ".")
			if len(parts) >= 2 && osvIsNumericIdent(parts[0]) && osvIsNumericIdent(parts[1]) {
				return "Alpine:v" + parts[0] + "." + parts[1]
			}
		}
	}
	return "Alpine"
}

// vulnDetectUbuntuPro reports whether Ubuntu Pro / ESM is attached according to
// /var/lib/ubuntu-advantage/status.json.
func vulnDetectUbuntuPro(statusPath string) bool {
	if statusPath == "" {
		return false
	}
	f, err := os.Open(statusPath)
	if err != nil {
		return false
	}
	defer f.Close()
	var st struct {
		Attached bool `json:"attached"`
		Services []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"services"`
	}
	if err := json.NewDecoder(io.LimitReader(f, 256<<10)).Decode(&st); err != nil {
		return false
	}
	if st.Attached {
		return true
	}
	for _, svc := range st.Services {
		name := strings.ToLower(strings.TrimSpace(svc.Name))
		status := strings.ToLower(strings.TrimSpace(svc.Status))
		if strings.HasPrefix(name, "esm") && status == "enabled" {
			return true
		}
	}
	return false
}

// vulnPromoteUbuntuProEcosystem converts "Ubuntu:20.04:LTS" to "Ubuntu:Pro:20.04:LTS".
func vulnPromoteUbuntuProEcosystem(eco string) string {
	trimmed := strings.TrimSpace(eco)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "ubuntu:") || strings.Contains(lower, ":pro:") {
		return trimmed
	}
	return "Ubuntu:Pro:" + trimmed[len("Ubuntu:"):]
}

// vulnPkgEffectiveEcosystem returns the effective OSV ecosystem for a package,
// promoting Ubuntu:<rel> to Ubuntu:Pro:<rel> when the package carries an +esm version.
func vulnPkgEffectiveEcosystem(pkg PackageRef) string {
	eco := strings.TrimSpace(pkg.Ecosystem)
	if strings.Contains(strings.ToLower(pkg.Version), "+esm") {
		return vulnPromoteUbuntuProEcosystem(eco)
	}
	return eco
}

func readKernelReleaseFromProc(procRoot string) string {
	if procRoot == "" {
		procRoot = "/proc"
	}
	data, err := os.ReadFile(filepath.Join(procRoot, "sys", "kernel", "osrelease"))
	if err == nil {
		if rel := strings.TrimSpace(string(data)); rel != "" {
			return rel
		}
	}
	return ""
}

func defaultRunningKernelRelease() string {
	if rel := readKernelReleaseFromProc("/proc"); rel != "" {
		return rel
	}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		return strings.TrimSpace(unix.ByteSliceToString(uts.Release[:]))
	}
	return ""
}

func currentRunningKernelRelease() string {
	if fn := runningKernelReleaseFn; fn != nil {
		return strings.TrimSpace(fn())
	}
	return ""
}

var kernelArchSuffixes = []string{
	".x86_64",
	".aarch64",
	".arm64",
	".amd64",
	".ppc64le",
	".s390x",
	".riscv64",
	".i686",
	".i386",
	".armv7hl",
}

func stripKernelArchSuffix(release string) string {
	rel := strings.TrimSpace(release)
	lower := strings.ToLower(rel)
	for _, sfx := range kernelArchSuffixes {
		if idx := strings.Index(lower, sfx); idx > 0 {
			after := idx + len(sfx)
			if after == len(rel) || rel[after] == '+' || rel[after] == '-' {
				return rel[:idx]
			}
		}
	}
	return rel
}

// splitKernelRelease decomposes a Linux `uname -r` release string into:
// - cleanRel: release with trailing RPM-style arch suffix (e.g. .x86_64) stripped
// - abiPrefix: <upstream>-<abi> when the 2nd dash component starts with a digit (e.g. "5.4.0-216", "6.1.0-28", "5.14.0-427.37.1.el9_4")
// - upstream: leading upstream version component before the first '-' (e.g. "5.4.0", "6.6.58")
// - flavor: trailing kernel flavor suffix if present (e.g. "generic", "amd64", "cloud-amd64", "lts")
func splitKernelRelease(release string) (cleanRel, abiPrefix, upstream, flavor string) {
	cleanRel = stripKernelArchSuffix(release)
	if cleanRel == "" {
		return "", "", "", ""
	}
	firstDash := strings.IndexByte(cleanRel, '-')
	if firstDash < 0 {
		return cleanRel, cleanRel, cleanRel, ""
	}
	upstream = cleanRel[:firstDash]
	rest := cleanRel[firstDash+1:]
	if rest == "" {
		return cleanRel, upstream, upstream, ""
	}
	secondDash := strings.IndexByte(rest, '-')
	var abi string
	if secondDash < 0 {
		abi = rest
	} else {
		abi = rest[:secondDash]
		flavor = rest[secondDash+1:]
	}
	if len(abi) > 0 && abi[0] >= '0' && abi[0] <= '9' {
		abiPrefix = upstream + "-" + abi
	} else {
		abiPrefix = upstream
		flavor = rest
	}
	return cleanRel, abiPrefix, upstream, flavor
}

// extractKernelABIPrefix extracts the running kernel ABI prefix from `uname -r`
// (e.g. "5.4.0-216" from "5.4.0-216-generic", "6.1.0-28" from "6.1.0-28-amd64").
func extractKernelABIPrefix(release string) string {
	_, abiPrefix, _, _ := splitKernelRelease(release)
	return abiPrefix
}

// isLinuxKernelPackage reports whether a distro binary/source package represents
// a Linux kernel image, module, header, or signed kernel package.
func isLinuxKernelPackage(binName, srcName string) bool {
	b := strings.ToLower(strings.TrimSpace(binName))
	s := strings.ToLower(strings.TrimSpace(srcName))

	if b == "kernel-srpm-macros" || b == "kernel-rpm-macros" ||
		s == "kernel-srpm-macros" || s == "kernel-rpm-macros" {
		return false
	}

	if b == "kernel" || strings.HasPrefix(b, "kernel-") ||
		strings.HasPrefix(b, "linux-image-") ||
		strings.HasPrefix(b, "linux-modules-") ||
		strings.HasPrefix(b, "linux-headers-") ||
		strings.HasPrefix(b, "linux-objects-") ||
		strings.HasPrefix(b, "linux-buildinfo-") ||
		strings.HasPrefix(b, "linux-tools-") {
		return true
	}

	switch b {
	case "linux-lts", "linux-virt", "linux-edge", "linux-rpi", "linux-rpi2", "linux-rpi4", "linux-stable", "linux-hardened", "linux-vanilla":
		return true
	}
	if strings.HasPrefix(b, "linux-lts-") || strings.HasPrefix(b, "linux-virt-") ||
		strings.HasPrefix(b, "linux-edge-") || strings.HasPrefix(b, "linux-rpi-") {
		return true
	}

	if s == "linux" || s == "linux-signed" || s == "kernel" ||
		strings.HasPrefix(s, "linux-signed-") ||
		strings.HasPrefix(s, "linux-hwe-") ||
		strings.HasPrefix(s, "linux-aws") ||
		strings.HasPrefix(s, "linux-gcp") ||
		strings.HasPrefix(s, "linux-azure") ||
		strings.HasPrefix(s, "linux-kvm") ||
		strings.HasPrefix(s, "linux-oracle") ||
		strings.HasPrefix(s, "linux-ibm") ||
		strings.HasPrefix(s, "linux-lowlatency") ||
		strings.HasPrefix(s, "linux-raspi") ||
		strings.HasPrefix(s, "linux-oem") ||
		strings.HasPrefix(s, "linux-gke") ||
		strings.HasPrefix(s, "linux-intel") ||
		strings.HasPrefix(s, "linux-nvidia") ||
		strings.HasPrefix(s, "kernel-") {
		return true
	}

	switch s {
	case "linux-lts", "linux-virt", "linux-edge", "linux-rpi", "linux-rpi2", "linux-rpi4", "linux-stable", "linux-hardened", "linux-vanilla":
		return true
	}
	return false
}

// kernelTokenMatches reports whether needle appears inside haystack on numeric/dot boundaries
// (so ABI "5.4.0-21" does not falsely match "5.4.0-216").
func kernelTokenMatches(haystack, needle string) bool {
	h := strings.ToLower(strings.TrimSpace(haystack))
	n := strings.ToLower(strings.TrimSpace(needle))
	if h == "" || n == "" {
		return false
	}
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	off := 0
	for off < len(h) {
		idx := strings.Index(h[off:], n)
		if idx < 0 {
			return false
		}
		pos := off + idx
		end := pos + len(n)
		leftOK := pos == 0 || (!isDigit(h[pos-1]) && h[pos-1] != '.')
		rightOK := end == len(h) || !isDigit(h[end])
		if leftOK && rightOK {
			return true
		}
		off = pos + 1
	}
	return false
}

func kernelBinNameHasConflictingFlavor(binName, abiPrefix, flavor string) bool {
	if flavor == "" || abiPrefix == "" {
		return false
	}
	lb := strings.ToLower(strings.TrimSpace(binName))
	la := strings.ToLower(strings.TrimSpace(abiPrefix))
	lf := strings.ToLower(strings.TrimSpace(flavor))
	needle := la + "-"
	idx := strings.Index(lb, needle)
	if idx < 0 {
		return false
	}
	suffix := lb[idx+len(needle):]
	if suffix == "" || suffix == lf || strings.HasPrefix(suffix, lf+"-") ||
		suffix == "common" || strings.HasPrefix(suffix, "common-") {
		return false
	}
	return true
}

func matchesRunningKernel(binName, srcName, binVer, srcVer, runningRelease string, isAPK bool) bool {
	cleanRel, abiPrefix, upstream, flavor := splitKernelRelease(runningRelease)
	if cleanRel == "" {
		return true
	}
	if kernelBinNameHasConflictingFlavor(binName, abiPrefix, flavor) {
		return false
	}
	for _, field := range []string{binName, binVer, srcVer} {
		if kernelTokenMatches(field, cleanRel) {
			return true
		}
	}
	if abiPrefix != "" && abiPrefix != cleanRel {
		for _, field := range []string{binName, binVer, srcVer} {
			if kernelTokenMatches(field, abiPrefix) {
				return true
			}
		}
	}
	if isAPK && upstream != "" {
		if flavor != "" {
			wantPkg := "linux-" + strings.ToLower(flavor)
			lb := strings.ToLower(strings.TrimSpace(binName))
			ls := strings.ToLower(strings.TrimSpace(srcName))
			if strings.HasPrefix(lb, "linux-") && lb != wantPkg && !strings.HasPrefix(lb, wantPkg+"-") &&
				(ls == "" || (ls != wantPkg && !strings.HasPrefix(ls, wantPkg+"-"))) {
				return false
			}
		}
		if kernelTokenMatches(binVer, upstream) || kernelTokenMatches(srcVer, upstream) {
			return true
		}
	}
	return false
}

// parseDPKGQueryOutput parses tab-separated output from:
// dpkg-query -W -f=${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n
// filtering to installed ("ii" and held "hi") packages, querying by source package/version for OSV.dev accuracy,
// matching kernel packages against the running kernel ABI, keeping the highest version per source package,
// counting unique source packages toward maxInventoryPackages, and merging Exposure across binary packages.
func parseDPKGQueryOutput(out []byte, detectedEco string, ports []core.PortExposure, add func(PackageRef)) {
	dpkgParseQueryWithOwners(out, detectedEco, ports, nil, add)
}

func dpkgParseQueryWithOwners(out []byte, detectedEco string, ports []core.PortExposure, ownerPkgs map[string]string, add func(PackageRef)) {
	dpkgParseQueryWithKernel(out, detectedEco, ports, ownerPkgs, currentRunningKernelRelease(), add)
}

func dpkgParseQueryWithKernel(out []byte, detectedEco string, ports []core.PortExposure, ownerPkgs map[string]string, runningKernel string, add func(PackageRef)) {
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	entries := make([]PackageRef, 0)
	idxBySource := make(map[string]int)
	skipped := 0
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), "\t")
		if len(parts) < 3 {
			continue
		}
		status := strings.TrimSpace(parts[0])
		if len(status) < 2 || status[1] != 'i' {
			continue
		}
		binName := strings.TrimSpace(parts[1])
		binVer := strings.TrimSpace(parts[2])
		if binName == "" || binVer == "" {
			continue
		}
		srcName := ""
		if len(parts) >= 4 {
			srcName = strings.TrimSpace(parts[3])
			if idx := strings.IndexByte(srcName, ' '); idx > 0 {
				srcName = strings.TrimSpace(srcName[:idx])
			}
		}
		srcVer := ""
		if len(parts) >= 5 {
			srcVer = strings.TrimSpace(parts[4])
		}
		qName := srcName
		if qName == "" {
			qName = binName
		}
		qVer := srcVer
		if qVer == "" {
			qVer = binVer
		}
		if runningKernel != "" && isLinuxKernelPackage(binName, qName) &&
			!matchesRunningKernel(binName, qName, binVer, qVer, runningKernel, false) {
			continue
		}
		eco := detectedEco
		if eco == "" {
			if strings.Contains(strings.ToLower(qVer), "ubuntu") {
				eco = "Ubuntu"
			} else {
				eco = "Debian"
			}
		}
		if strings.Contains(strings.ToLower(qVer), "+esm") || strings.Contains(strings.ToLower(binVer), "+esm") {
			eco = vulnPromoteUbuntuProEcosystem(eco)
		}
		svc, exposed := pkgLookupOwnerExposure(ownerPkgs, binName, qName)
		if s2, e2 := correlatePackageExposure(binName, ports); e2 {
			exposed = true
			svc = mergeServiceNames(svc, s2)
		}
		if qName != binName {
			if s2, e2 := correlatePackageExposure(qName, ports); e2 {
				exposed = true
				svc = mergeServiceNames(svc, s2)
			}
		}
		srcKey := strings.ToLower(qName)
		if idx, exists := idxBySource[srcKey]; exists {
			cur := &entries[idx]
			cmp := dpkgCompareVersion(qVer, cur.Version)
			if cmp > 0 {
				cur.Version = qVer
				cur.Ecosystem = eco
			} else if cmp == 0 && strings.Contains(strings.ToLower(eco), ":pro:") && !strings.Contains(strings.ToLower(cur.Ecosystem), ":pro:") {
				cur.Ecosystem = eco
			}
			if exposed {
				cur.Exposed = true
			}
			if svc != "" {
				cur.Service = mergeServiceNames(cur.Service, svc)
			}
			continue
		}
		if len(entries) >= maxInventoryPackages {
			skipped++
			continue
		}
		idxBySource[srcKey] = len(entries)
		entries = append(entries, PackageRef{Name: qName, Version: qVer, Ecosystem: eco, Service: svc, Exposed: exposed})
	}
	for _, p := range entries {
		add(p)
	}
	if skipped > 0 {
		slog.Warn("dpkg package inventory exceeded maxInventoryPackages cap; truncating", "cap", maxInventoryPackages, "skipped_packages", skipped)
	}
}

// parseAPKInfoOutput parses `apk info -v` lines of the form `<name>-<ver>-r<rev>`.
func parseAPKInfoOutput(out []byte, alpineEco string, ports []core.PortExposure, add func(PackageRef)) {
	apkParseInfoWithOwners(out, alpineEco, ports, nil, add)
}

func apkParseInfoWithOwners(out []byte, alpineEco string, ports []core.PortExposure, ownerPkgs map[string]string, add func(PackageRef)) {
	apkParseInfoWithKernel(out, alpineEco, ports, ownerPkgs, currentRunningKernelRelease(), add)
}

func apkParseInfoWithKernel(out []byte, alpineEco string, ports []core.PortExposure, ownerPkgs map[string]string, runningKernel string, add func(PackageRef)) {
	if alpineEco == "" {
		alpineEco = "Alpine"
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	entries := make([]PackageRef, 0)
	idxByPkg := make(map[string]int)
	skipped := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		m := reAPKPackage.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		pkgName, pkgVer := m[1], m[2]
		if runningKernel != "" && isLinuxKernelPackage(pkgName, pkgName) &&
			!matchesRunningKernel(pkgName, pkgName, pkgVer, pkgVer, runningKernel, true) {
			continue
		}
		svc, exposed := pkgLookupOwnerExposure(ownerPkgs, pkgName)
		if s2, e2 := correlatePackageExposure(pkgName, ports); e2 {
			exposed = true
			svc = mergeServiceNames(svc, s2)
		}
		pkgKey := strings.ToLower(pkgName)
		if idx, exists := idxByPkg[pkgKey]; exists {
			cur := &entries[idx]
			if apkCompareVersion(pkgVer, cur.Version) > 0 {
				cur.Version = pkgVer
			}
			if exposed {
				cur.Exposed = true
			}
			if svc != "" {
				cur.Service = mergeServiceNames(cur.Service, svc)
			}
			continue
		}
		if len(entries) >= maxInventoryPackages {
			skipped++
			continue
		}
		idxByPkg[pkgKey] = len(entries)
		entries = append(entries, PackageRef{Name: pkgName, Version: pkgVer, Ecosystem: alpineEco, Service: svc, Exposed: exposed})
	}
	for _, p := range entries {
		add(p)
	}
	if skipped > 0 {
		slog.Warn("apk package inventory exceeded maxInventoryPackages cap; truncating", "cap", maxInventoryPackages, "skipped_packages", skipped)
	}
}

// apkParseInstalledDB parses /lib/apk/db/installed stanzas, querying by APK origin (`o:`)
// falling back to binary package (`P:`) for OSV.dev Alpine SecDB accuracy.
func apkParseInstalledDB(out []byte, alpineEco string, ports []core.PortExposure, ownerPkgs map[string]string, add func(PackageRef)) {
	apkParseInstalledDBWithKernel(out, alpineEco, ports, ownerPkgs, currentRunningKernelRelease(), add)
}

func apkParseInstalledDBWithKernel(out []byte, alpineEco string, ports []core.PortExposure, ownerPkgs map[string]string, runningKernel string, add func(PackageRef)) {
	if alpineEco == "" {
		alpineEco = "Alpine"
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	entries := make([]PackageRef, 0)
	idxByOrigin := make(map[string]int)
	skipped := 0
	var pkgName, pkgVer, origin string

	flush := func() {
		defer func() {
			pkgName, pkgVer, origin = "", "", ""
		}()
		if pkgName == "" || pkgVer == "" {
			return
		}
		qName := origin
		if qName == "" {
			qName = pkgName
		}
		if runningKernel != "" && isLinuxKernelPackage(pkgName, qName) &&
			!matchesRunningKernel(pkgName, qName, pkgVer, pkgVer, runningKernel, true) {
			return
		}
		svc, exposed := pkgLookupOwnerExposure(ownerPkgs, pkgName, qName)
		if s2, e2 := correlatePackageExposure(pkgName, ports); e2 {
			exposed = true
			svc = mergeServiceNames(svc, s2)
		}
		if qName != pkgName {
			if s2, e2 := correlatePackageExposure(qName, ports); e2 {
				exposed = true
				svc = mergeServiceNames(svc, s2)
			}
		}
		originKey := strings.ToLower(qName)
		if idx, exists := idxByOrigin[originKey]; exists {
			cur := &entries[idx]
			if apkCompareVersion(pkgVer, cur.Version) > 0 {
				cur.Version = pkgVer
			}
			if exposed {
				cur.Exposed = true
			}
			if svc != "" {
				cur.Service = mergeServiceNames(cur.Service, svc)
			}
			return
		}
		if len(entries) >= maxInventoryPackages {
			skipped++
			return
		}
		idxByOrigin[originKey] = len(entries)
		entries = append(entries, PackageRef{Name: qName, Version: pkgVer, Ecosystem: alpineEco, Service: svc, Exposed: exposed})
	}

	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		val := strings.TrimSpace(line[2:])
		switch line[0] {
		case 'P':
			pkgName = val
		case 'V':
			pkgVer = val
		case 'o':
			origin = val
		}
	}
	flush()
	for _, p := range entries {
		add(p)
	}
	if skipped > 0 {
		slog.Warn("apk installed DB inventory exceeded maxInventoryPackages cap; truncating", "cap", maxInventoryPackages, "skipped_packages", skipped)
	}
}

// detectRPMEcosystem inspects an os-release file and returns the OSV.dev ecosystem string
// for RPM-based distributions (Red Hat, Rocky Linux, AlmaLinux, Fedora, Amazon Linux, etc.).
func detectRPMEcosystem(osReleasePath string) string {
	if osReleasePath == "" {
		return "Red Hat"
	}
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return "Red Hat"
	}
	var id, idLike, verID string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "ID_LIKE":
			idLike = strings.ToLower(v)
		case "VERSION_ID":
			verID = v
		}
	}
	major := strings.SplitN(verID, ".", 2)[0]
	switch {
	case id == "rhel" || id == "centos":
		return "Red Hat"
	case id == "rocky":
		if major != "" {
			return "Rocky Linux:" + major
		}
		return "Rocky Linux"
	case id == "almalinux" || id == "alma":
		if major != "" {
			return "AlmaLinux:" + major
		}
		return "AlmaLinux"
	case id == "fedora":
		return "Fedora"
	case id == "amzn":
		if major != "" {
			return "Amazon Linux:" + major
		}
		return "Amazon Linux"
	case id == "ol":
		if major != "" {
			return "Oracle Linux:" + major
		}
		return "Oracle Linux"
	case strings.HasPrefix(id, "opensuse"):
		return "openSUSE"
	case id == "sles" || id == "sled":
		return "SUSE"
	}
	switch {
	case strings.Contains(idLike, "rhel") || strings.Contains(idLike, "centos"):
		return "Red Hat"
	case strings.Contains(idLike, "fedora"):
		return "Fedora"
	case strings.Contains(idLike, "suse"):
		return "SUSE"
	default:
		return "Red Hat"
	}
}

// extractRPMSourceName derives the source package name from an RPM SOURCERPM field
// (e.g., "openssl-3.0.7-27.el9.src.rpm" -> "openssl").
func extractRPMSourceName(srcRPM, verRel string) string {
	s := strings.TrimSpace(srcRPM)
	if s == "" || s == "(none)" {
		return ""
	}
	s = strings.TrimSuffix(s, ".src.rpm")
	s = strings.TrimSuffix(s, ".nosrc.rpm")
	if verRel != "" && strings.HasSuffix(s, "-"+verRel) {
		return strings.TrimSuffix(s, "-"+verRel)
	}
	// Fallback: strip the trailing -<version>-<release> components.
	if i := strings.LastIndexByte(s, '-'); i > 0 {
		if j := strings.LastIndexByte(s[:i], '-'); j > 0 {
			return s[:j]
		}
	}
	return s
}

// parseRPMQueryOutput parses tab-separated output from:
// rpm -qa --qf '%{EPOCH}\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n'
// (and remains backward-compatible with 2/3-column '%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n').
func parseRPMQueryOutput(out []byte, rpmEco string, ports []core.PortExposure, add func(PackageRef)) {
	rpmParseQueryWithOwners(out, rpmEco, ports, nil, add)
}

func rpmParseQueryWithOwners(out []byte, rpmEco string, ports []core.PortExposure, ownerPkgs map[string]string, add func(PackageRef)) {
	rpmParseQueryWithKernel(out, rpmEco, ports, ownerPkgs, currentRunningKernelRelease(), add)
}

func rpmParseQueryWithKernel(out []byte, rpmEco string, ports []core.PortExposure, ownerPkgs map[string]string, runningKernel string, add func(PackageRef)) {
	if rpmEco == "" {
		rpmEco = "Red Hat"
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	entries := make([]PackageRef, 0)
	idxByBin := make(map[string]int)
	skipped := 0
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), "\t")
		if len(parts) < 2 {
			continue
		}
		var epoch, binName, verRel, srcRPM string
		if len(parts) >= 4 {
			epoch = strings.TrimSpace(parts[0])
			binName = strings.TrimSpace(parts[1])
			verRel = strings.TrimSpace(parts[2])
			srcRPM = parts[3]
		} else {
			binName = strings.TrimSpace(parts[0])
			verRel = strings.TrimSpace(parts[1])
			if len(parts) >= 3 {
				srcRPM = parts[2]
			}
		}
		if binName == "" || verRel == "" || binName == "gpg-pubkey" {
			continue
		}
		srcName := extractRPMSourceName(srcRPM, verRel)
		version := verRel
		if epoch != "" && !strings.EqualFold(epoch, "(none)") && !strings.Contains(verRel, ":") {
			if ep, err := strconv.Atoi(epoch); err == nil && ep > 0 {
				version = strconv.Itoa(ep) + ":" + verRel
			}
		}
		if runningKernel != "" && isLinuxKernelPackage(binName, srcName) &&
			!matchesRunningKernel(binName, srcName, version, verRel, runningKernel, false) {
			continue
		}
		svc, exposed := pkgLookupOwnerExposure(ownerPkgs, binName, srcName)
		if s2, e2 := correlatePackageExposure(binName, ports); e2 {
			exposed = true
			svc = mergeServiceNames(svc, s2)
		}
		if srcName != "" && srcName != binName {
			if s2, e2 := correlatePackageExposure(srcName, ports); e2 {
				exposed = true
				svc = mergeServiceNames(svc, s2)
			}
		}
		binKey := strings.ToLower(binName)
		if idx, exists := idxByBin[binKey]; exists {
			cur := &entries[idx]
			if rpmCompareVersion(version, cur.Version) > 0 {
				cur.Version = version
			}
			if exposed {
				cur.Exposed = true
			}
			if svc != "" {
				cur.Service = mergeServiceNames(cur.Service, svc)
			}
			continue
		}
		if len(entries) >= maxInventoryPackages {
			skipped++
			continue
		}
		idxByBin[binKey] = len(entries)
		entries = append(entries, PackageRef{Name: binName, Version: version, Ecosystem: rpmEco, Service: svc, Exposed: exposed})
	}
	for _, p := range entries {
		add(p)
	}
	if skipped > 0 {
		slog.Warn("rpm package inventory exceeded maxInventoryPackages cap; truncating", "cap", maxInventoryPackages, "skipped_packages", skipped)
	}
}

// mapSharedLibToPackages maps a loaded shared library basename (e.g. "libssl.so.3")
// to canonical package names across Debian/Ubuntu, RPM, and Alpine ecosystems.
func mapSharedLibToPackages(soBase string) []string {
	lower := strings.ToLower(strings.TrimSpace(soBase))
	if !strings.Contains(lower, ".so") {
		return nil
	}
	switch {
	case strings.HasPrefix(lower, "libssl.so"):
		return []string{"openssl", "libssl"}
	case strings.HasPrefix(lower, "libcrypto.so"):
		return []string{"openssl", "libcrypto"}
	case strings.HasPrefix(lower, "libc.so"):
		return []string{"glibc", "libc6"}
	case strings.HasPrefix(lower, "ld-musl"):
		return []string{"musl"}
	case strings.HasPrefix(lower, "libcurl.so") || strings.HasPrefix(lower, "libcurl-"):
		return []string{"curl", "libcurl"}
	case strings.HasPrefix(lower, "libssh2.so") || strings.HasPrefix(lower, "libssh2-"):
		return []string{"libssh2"}
	case strings.HasPrefix(lower, "libssh.so") || strings.HasPrefix(lower, "libssh-"):
		return []string{"libssh"}
	case strings.HasPrefix(lower, "libpq.so"):
		return []string{"postgresql", "libpq"}
	case strings.HasPrefix(lower, "libxml2.so"):
		return []string{"libxml2"}
	case strings.HasPrefix(lower, "libexpat.so"):
		return []string{"expat", "libexpat"}
	case strings.HasPrefix(lower, "libz.so"):
		return []string{"zlib"}
	case strings.HasPrefix(lower, "libnghttp2.so"):
		return []string{"nghttp2", "libnghttp2"}
	case strings.HasPrefix(lower, "libpcre2"):
		return []string{"pcre2", "libpcre2"}
	case strings.HasPrefix(lower, "libgnutls.so"):
		return []string{"gnutls28", "gnutls"}
	case strings.HasPrefix(lower, "libsystemd.so"):
		return []string{"systemd"}
	default:
		return nil
	}
}

// parseProcMapsLibraries extracts unique mapped library package names from a /proc/<pid>/maps stream.
func parseProcMapsLibraries(r io.Reader) []string {
	seen := make(map[string]struct{})
	var out []string
	scanner := bufio.NewScanner(io.LimitReader(r, maxProcMapsBytes))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.Contains(line, ".so") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		path := strings.Join(fields[5:], " ")
		path = strings.TrimSuffix(path, " (deleted)")
		if !strings.HasPrefix(path, "/") {
			continue
		}
		base := filepath.Base(path)
		for _, pkg := range mapSharedLibToPackages(base) {
			if _, ok := seen[pkg]; !ok {
				seen[pkg] = struct{}{}
				out = append(out, pkg)
			}
		}
	}
	return out
}

// collectExposedLibraries inspects /proc/<pid>/maps for every public-listening PID
// and returns a map of exposed library package name -> listening service name.
func collectExposedLibraries(procRoot string, ports []core.PortExposure) map[string]string {
	if len(ports) == 0 {
		return nil
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	exposed := make(map[string]string)
	seenPID := make(map[int]struct{})
	for _, pe := range ports {
		if !pe.Public || pe.PID <= 0 {
			continue
		}
		if _, done := seenPID[pe.PID]; done {
			continue
		}
		seenPID[pe.PID] = struct{}{}
		f, err := os.Open(filepath.Join(procRoot, strconv.Itoa(pe.PID), "maps"))
		if err != nil {
			continue
		}
		libs := parseProcMapsLibraries(f)
		_ = f.Close()
		svc := pe.ProcessName
		for _, pkg := range libs {
			if prev, exists := exposed[pkg]; !exists {
				exposed[pkg] = svc
			} else if svc != "" {
				exposed[pkg] = mergeServiceNames(prev, svc)
			}
		}
	}
	return exposed
}

// matchExposedLibrary checks whether pkgName matches a shared library package loaded by a public listener.
func matchExposedLibrary(pkgName string, exposedLibs map[string]string) (service string, exposed bool) {
	if len(exposedLibs) == 0 {
		return "", false
	}
	lowerPkg := strings.ToLower(strings.TrimSpace(pkgName))
	if lowerPkg == "" {
		return "", false
	}
	if svc, ok := exposedLibs[lowerPkg]; ok {
		return svc, true
	}
	for libPkg, svc := range exposedLibs {
		if len(libPkg) < 3 {
			continue
		}
		// Never let bare "libc" over-match unrelated packages like "libc-ares*".
		if libPkg == "libc" {
			if strings.HasPrefix(lowerPkg, "libc") && len(lowerPkg) > 4 && lowerPkg[4] >= '0' && lowerPkg[4] <= '9' {
				return svc, true
			}
			continue
		}
		if strings.HasPrefix(lowerPkg, libPkg) && len(lowerPkg) > len(libPkg) {
			next := lowerPkg[len(libPkg)]
			if next == '-' || next == '_' || next == '.' || next == ':' || (next >= '0' && next <= '9') {
				return svc, true
			}
		}
	}
	return "", false
}

func pkgLookupOwnerExposure(ownerPkgs map[string]string, names ...string) (string, bool) {
	if len(ownerPkgs) == 0 {
		return "", false
	}
	var svc string
	exposed := false
	for _, n := range names {
		key := strings.ToLower(strings.TrimSpace(n))
		if key == "" {
			continue
		}
		if s, ok := ownerPkgs[key]; ok {
			exposed = true
			svc = mergeServiceNames(svc, s)
		}
	}
	return svc, exposed
}

func pkgParseDPKGOwnerOutput(out []byte) []string {
	var pkgs []string
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "diversion ") || strings.HasPrefix(line, "local diversion ") {
			continue
		}
		left, _, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		for _, tok := range strings.Split(left, ",") {
			p := strings.TrimSpace(tok)
			if archIdx := strings.IndexByte(p, ':'); archIdx > 0 {
				p = strings.TrimSpace(p[:archIdx])
			}
			if p == "" {
				continue
			}
			lp := strings.ToLower(p)
			if _, dup := seen[lp]; !dup {
				seen[lp] = struct{}{}
				pkgs = append(pkgs, p)
			}
		}
	}
	return pkgs
}

func pkgParseRPMOwnerOutput(out []byte) []string {
	var pkgs []string
	seen := make(map[string]struct{})
	addName := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" || n == "(none)" || n == "gpg-pubkey" {
			return
		}
		ln := strings.ToLower(n)
		if _, dup := seen[ln]; !dup {
			seen[ln] = struct{}{}
			pkgs = append(pkgs, n)
		}
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		addName(parts[0])
		if len(parts) >= 2 {
			addName(extractRPMSourceName(parts[1], ""))
		}
	}
	return pkgs
}

func pkgParseAPKOwnerOutput(out []byte) []string {
	var pkgs []string
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		_, right, ok := strings.Cut(line, " is owned by ")
		if !ok {
			continue
		}
		owner := strings.TrimSpace(right)
		if m := reAPKPackage.FindStringSubmatch(owner); len(m) == 3 {
			owner = m[1]
		}
		if owner == "" {
			continue
		}
		lo := strings.ToLower(owner)
		if _, dup := seen[lo]; !dup {
			seen[lo] = struct{}{}
			pkgs = append(pkgs, owner)
		}
	}
	return pkgs
}

// pkgDefaultResolveExeOwners resolves the distro package(s) owning a listener executable path
// using dpkg -S / rpm -qf / apk info --who-owns with a short 2s timeout.
func pkgDefaultResolveExeOwners(ctx context.Context, exePath string) []string {
	p := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(exePath), " (deleted)"))
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "-") {
		return nil
	}
	candidates := []string{p}
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" && resolved != p && strings.HasPrefix(resolved, "/") {
		candidates = append(candidates, resolved)
	}
	// Handle Debian/Ubuntu /usr-merge path aliases (/usr/sbin/X <-> /sbin/X).
	if strings.HasPrefix(p, "/usr/bin/") || strings.HasPrefix(p, "/usr/sbin/") || strings.HasPrefix(p, "/usr/lib/") {
		candidates = append(candidates, strings.TrimPrefix(p, "/usr"))
	} else if strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/sbin/") || strings.HasPrefix(p, "/lib/") {
		candidates = append(candidates, "/usr"+p)
	}

	if _, err := exec.LookPath("dpkg"); err == nil {
		for _, cand := range candidates {
			cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			cmd, err := execsafe.CommandContext(cmdCtx, []string{"dpkg"}, "dpkg", execsafe.WithEndOfOptions([]string{"-S"}, cand)...)
			var out []byte
			if err == nil {
				out, err = cmd.Output()
			}
			cancel()
			if err == nil {
				if pkgs := pkgParseDPKGOwnerOutput(out); len(pkgs) > 0 {
					return pkgs
				}
			}
		}
		return nil
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		for _, cand := range candidates {
			cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			cmd, err := execsafe.CommandContext(cmdCtx, []string{"rpm"}, "rpm", execsafe.WithEndOfOptions([]string{"-qf", "--qf", "%{NAME}\t%{SOURCERPM}\n"}, cand)...)
			var out []byte
			if err == nil {
				out, err = cmd.Output()
			}
			cancel()
			if err == nil {
				if pkgs := pkgParseRPMOwnerOutput(out); len(pkgs) > 0 {
					return pkgs
				}
			}
		}
		return nil
	}
	if _, err := exec.LookPath("apk"); err == nil {
		for _, cand := range candidates {
			cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			cmd, err := execsafe.CommandContext(cmdCtx, []string{"apk"}, "apk", execsafe.WithEndOfOptions([]string{"info", "--who-owns"}, cand)...)
			var out []byte
			if err == nil {
				out, err = cmd.Output()
			}
			cancel()
			if err == nil {
				if pkgs := pkgParseAPKOwnerOutput(out); len(pkgs) > 0 {
					return pkgs
				}
			}
		}
	}
	return nil
}

// pkgCollectExposedOwners resolves /proc/<pid>/exe owning packages at most once per
// unique public listener executable path.
func pkgCollectExposedOwners(ctx context.Context, procRoot string, ports []core.PortExposure, resolver func(context.Context, string) []string) map[string]string {
	if len(ports) == 0 || resolver == nil {
		return nil
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	resolvedByExe := make(map[string][]string)
	owners := make(map[string]string)
	for _, pe := range ports {
		if !pe.Public || pe.PID <= 0 {
			continue
		}
		linkPath := filepath.Join(procRoot, strconv.Itoa(pe.PID), "exe")
		target, err := os.Readlink(linkPath)
		if err != nil {
			continue
		}
		exe := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(target), " (deleted)"))
		if exe == "" || !strings.HasPrefix(exe, "/") {
			continue
		}
		pkgs, done := resolvedByExe[exe]
		if !done {
			pkgs = resolver(ctx, exe)
			resolvedByExe[exe] = pkgs
		}
		svc := pe.ProcessName
		for _, pkg := range pkgs {
			key := strings.ToLower(strings.TrimSpace(pkg))
			if key == "" {
				continue
			}
			if prev, ok := owners[key]; !ok {
				owners[key] = svc
			} else if svc != "" {
				owners[key] = mergeServiceNames(prev, svc)
			}
		}
	}
	return owners
}

// CollectInventory gathers dpkg/apk/rpm packages, loaded shared libraries from public listeners,
// /proc/<pid>/exe owning packages, and Go buildinfo from listening service binaries.
func (c *VulnsCollector) CollectInventory(ctx context.Context) []PackageRef {
	c.mu.RLock()
	portsFn := c.portsFn
	osReleasePath := c.osReleasePath
	procRoot := c.procRoot
	apkDBPath := c.apkInstalledPath
	uaStatusPath := c.ubuntuProStatusPath
	exeOwnerFn := c.exeOwnerFn
	goInspectFn := c.goInspectFn
	kernelFn := c.runningKernelReleaseFn
	c.mu.RUnlock()
	if procRoot == "" {
		procRoot = "/proc"
	}
	if apkDBPath == "" {
		apkDBPath = apkDefaultInstalledDBPath
	}
	if uaStatusPath == "" {
		uaStatusPath = vulnDefaultUbuntuProStatusPath
	}
	if exeOwnerFn == nil {
		exeOwnerFn = pkgDefaultResolveExeOwners
	}
	if goInspectFn == nil {
		goInspectFn = InspectGoBinary
	}
	var runningKernel string
	if kernelFn != nil {
		runningKernel = strings.TrimSpace(kernelFn())
	} else if filepath.Clean(procRoot) != "/proc" {
		runningKernel = readKernelReleaseFromProc(procRoot)
	} else {
		runningKernel = currentRunningKernelRelease()
	}

	var ports []core.PortExposure
	if portsFn != nil {
		ports = portsFn()
	}
	exposedLibs := collectExposedLibraries(procRoot, ports)
	exposedOwners := pkgCollectExposedOwners(ctx, procRoot, ports, exeOwnerFn)

	var pkgs []PackageRef
	seenIdx := make(map[string]int)
	add := func(p PackageRef) {
		if p.Name == "" || p.Version == "" {
			return
		}
		if len(exposedOwners) > 0 {
			if svc, ok := pkgLookupOwnerExposure(exposedOwners, p.Name); ok {
				p.Exposed = true
				p.Service = mergeServiceNames(p.Service, svc)
			}
		}
		if !p.Exposed && len(exposedLibs) > 0 {
			if svc, ok := matchExposedLibrary(p.Name, exposedLibs); ok {
				p.Exposed = true
				p.Service = mergeServiceNames(p.Service, svc)
			}
		}
		key := p.Ecosystem + ":" + p.Name + "@" + p.Version
		if idx, ok := seenIdx[key]; ok {
			if p.Exposed {
				pkgs[idx].Exposed = true
			}
			if p.Service != "" {
				pkgs[idx].Service = mergeServiceNames(pkgs[idx].Service, p.Service)
			}
			return
		}
		seenIdx[key] = len(pkgs)
		pkgs = append(pkgs, p)
	}

	// 1. Go debug/buildinfo from listening PIDs, deduplicated by (PID, exe).
	type vulnGoInspectKey struct {
		pid int
		exe string
	}
	type vulnGoInspectRes struct {
		refs []PackageRef
		err  error
	}
	inspectedGo := make(map[vulnGoInspectKey]vulnGoInspectRes)
	for _, pe := range ports {
		if pe.PID <= 0 {
			continue
		}
		// Open /proc/<pid>/exe directly so replaced/deleted running binaries still reflect the live ELF.
		exePath := filepath.Join(procRoot, strconv.Itoa(pe.PID), "exe")
		resolvedExe, err := os.Readlink(exePath)
		if err != nil || resolvedExe == "" {
			resolvedExe = exePath
		}
		gk := vulnGoInspectKey{pid: pe.PID, exe: resolvedExe}
		res, done := inspectedGo[gk]
		if !done {
			refs, ierr := goInspectFn(exePath)
			res = vulnGoInspectRes{refs: refs, err: ierr}
			inspectedGo[gk] = res
		}
		if res.err != nil {
			continue
		}
		for _, r := range res.refs {
			r.Service = pe.ProcessName
			r.Exposed = pe.Public
			r.BinaryAge = pe.BinaryAgeDays
			add(r)
		}
	}

	// 2. Debian/Ubuntu packages (dpkg-query) - installed ("ii") and held ("hi"), keyed by source package for OSV.dev.
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		detectedEco := detectDPKGEcosystemVersioned(osReleasePath)
		if vulnDetectUbuntuPro(uaStatusPath) {
			detectedEco = vulnPromoteUbuntuProEcosystem(detectedEco)
		}
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		cmd, err := execsafe.CommandContext(cmdCtx, []string{"dpkg-query"}, "dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n")
		var out []byte
		if err == nil {
			out, err = cmd.Output()
		}
		cancel()
		if err == nil {
			dpkgParseQueryWithKernel(out, detectedEco, ports, exposedOwners, runningKernel, add)
		}
	}

	// 3. Alpine packages: parse /lib/apk/db/installed (preserves o: origin) when readable,
	// falling back to `apk info -v`.
	alpineEco := detectAlpineEcosystem(osReleasePath)
	if apkData, err := os.ReadFile(apkDBPath); err == nil && len(apkData) > 0 {
		apkParseInstalledDBWithKernel(apkData, alpineEco, ports, exposedOwners, runningKernel, add)
	} else if _, err := exec.LookPath("apk"); err == nil {
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		cmd, err := execsafe.CommandContext(cmdCtx, []string{"apk"}, "apk", "info", "-v")
		var out []byte
		if err == nil {
			out, err = cmd.Output()
		}
		cancel()
		if err == nil {
			apkParseInfoWithKernel(out, alpineEco, ports, exposedOwners, runningKernel, add)
		}
	}

	// 4. RPM-based distros (RHEL, Rocky, AlmaLinux, Fedora, Amazon Linux, SUSE) if rpm is present.
	if _, err := exec.LookPath("rpm"); err == nil {
		rpmEco := detectRPMEcosystem(osReleasePath)
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		cmd, err := execsafe.CommandContext(cmdCtx, []string{"rpm"}, "rpm", "-qa", "--qf", "%{EPOCH}\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n")
		var out []byte
		if err == nil {
			out, err = cmd.Output()
		}
		cancel()
		if err == nil {
			rpmParseQueryWithKernel(out, rpmEco, ports, exposedOwners, runningKernel, add)
		}
	}

	return pkgs
}

var servicePackageAliases = map[string][]string{
	"nginx":           {"nginx"},
	"php":             {"php", "php-fpm"},
	"openssh":         {"sshd"},
	"sshd":            {"sshd"},
	"caddy":           {"caddy"},
	"postgres":        {"postgres", "postmaster"},
	"postgresql":      {"postgres", "postmaster"},
	"redis":           {"redis-server", "redis"},
	"docker":          {"dockerd", "docker-proxy"},
	"docker-ce":       {"dockerd", "docker-proxy"},
	"docker.io":       {"dockerd", "docker-proxy"},
	"apache":          {"apache2", "httpd"},
	"apache2":         {"apache2", "httpd"},
	"httpd":           {"apache2", "httpd"},
	"bind9":           {"named"},
	"bind":            {"named"},
	"postfix":         {"master", "smtpd", "qmgr"},
	"mysql":           {"mysqld", "mariadbd"},
	"mysql-8.0":       {"mysqld", "mariadbd"},
	"mariadb":         {"mariadbd", "mysqld"},
	"openjdk":         {"java"},
	"rabbitmq-server": {"beam.smp", "beam"},
	"rabbitmq":        {"beam.smp", "beam"},
	"erlang":          {"beam.smp", "beam"},
	"openldap":        {"slapd"},
	"slapd":           {"slapd"},
	"samba":           {"smbd", "nmbd"},
	"varnish":         {"varnishd"},
	"uvicorn":         {"uvicorn"},
	"gunicorn":        {"gunicorn"},
}

func pkgIsSepByte(c byte) bool {
	return c == '-' || c == '_' || c == '.' || c == ':'
}

func pkgTokenHasBoundary(s, prefix string) bool {
	if s == prefix {
		return true
	}
	if strings.HasPrefix(s, prefix) && len(s) > len(prefix) {
		return pkgIsSepByte(s[len(prefix)])
	}
	return false
}

func pkgTokenHasBoundaryOrDigit(s, prefix string) bool {
	if pkgTokenHasBoundary(s, prefix) {
		return true
	}
	if strings.HasPrefix(s, prefix) && len(s) > len(prefix) {
		next := s[len(prefix)]
		return next >= '0' && next <= '9'
	}
	return false
}

// pkgIsInterpreterOrAmbiguousProc identifies runtimes or generic daemon names whose
// raw proc prefix should NOT match arbitrary `<proc>-*` library packages.
func pkgIsInterpreterOrAmbiguousProc(proc string) bool {
	switch proc {
	case "node", "nodejs", "python", "python2", "python3", "java", "ruby", "perl", "master", "named", "beam", "beam.smp":
		return true
	}
	if strings.HasPrefix(proc, "python") && len(proc) > len("python") {
		rest := proc[len("python"):]
		if rest[0] >= '0' && rest[0] <= '9' {
			return true
		}
	}
	return false
}

// pkgMatchesRuntime strictly matches interpreter runtime packages (e.g., python3.12, nodejs)
// without over-matching unrelated library packages (python3-apt, node-lodash).
func pkgMatchesRuntime(lowerPkg, runtime string) bool {
	switch runtime {
	case "python":
		if lowerPkg == "python" || lowerPkg == "python2" || lowerPkg == "python3" {
			return true
		}
		if !strings.HasPrefix(lowerPkg, "python") {
			return false
		}
		rest := lowerPkg[len("python"):]
		// Allow version digits/dots (python3.12, python2.7) and core runtime subpackages (-minimal/-defaults/-stdlib).
		i := 0
		for i < len(rest) && ((rest[i] >= '0' && rest[i] <= '9') || rest[i] == '.') {
			i++
		}
		if i == 0 {
			return false
		}
		suffix := rest[i:]
		return suffix == "" || suffix == "-minimal" || suffix == "-defaults" || suffix == "-stdlib"
	case "node":
		if lowerPkg == "node" || lowerPkg == "nodejs" {
			return true
		}
		if strings.HasPrefix(lowerPkg, "nodejs") && len(lowerPkg) > len("nodejs") {
			next := lowerPkg[len("nodejs")]
			return pkgIsSepByte(next) || (next >= '0' && next <= '9')
		}
		return false
	default:
		return false
	}
}

func pkgProcMatchesAlias(proc, alias string) bool {
	if proc == alias {
		return true
	}
	// Short/ambiguous daemon names must match exactly or at a separator boundary, never via substring.
	switch alias {
	case "master", "named", "java", "node", "beam", "beam.smp", "slapd", "smbd", "nmbd", "varnishd", "sshd", "mysqld", "mariadbd", "dockerd", "docker-proxy":
		return pkgTokenHasBoundary(proc, alias)
	default:
		return pkgTokenHasBoundaryOrDigit(proc, alias)
	}
}

func packageMatchesProcName(lowerPkg, proc string) bool {
	if lowerPkg == "" || proc == "" {
		return false
	}
	if lowerPkg == proc {
		return true
	}
	if pkgIsInterpreterOrAmbiguousProc(proc) {
		return false
	}
	// Require separator boundary (or version digit) and >=4 chars to avoid short dpkg name FPs
	// (e.g. "ed" in "redis-server", "at" in "tomcat", "apr" in "haproxy", "dd" in "caddy").
	if len(proc) >= 4 && pkgTokenHasBoundaryOrDigit(lowerPkg, proc) {
		return true
	}
	if len(lowerPkg) >= 4 && !pkgIsInterpreterOrAmbiguousProc(lowerPkg) {
		if strings.HasPrefix(proc, lowerPkg+"-") || strings.HasPrefix(proc, lowerPkg+"_") ||
			strings.HasPrefix(proc, lowerPkg+".") || strings.HasPrefix(proc, lowerPkg+":") ||
			strings.HasSuffix(proc, "-"+lowerPkg) || strings.HasSuffix(proc, "_"+lowerPkg) ||
			strings.Contains(proc, "-"+lowerPkg+"-") {
			return true
		}
	}
	return false
}

func correlatePackageExposure(pkgName string, ports []core.PortExposure) (service string, exposed bool) {
	if len(ports) == 0 {
		return "", false
	}
	lowerPkg := strings.ToLower(strings.TrimSpace(pkgName))
	if lowerPkg == "" {
		return "", false
	}
	for _, pe := range ports {
		if !pe.Public {
			continue
		}
		proc := strings.ToLower(strings.TrimSpace(pe.ProcessName))
		if proc == "" {
			continue
		}
		if packageMatchesProcName(lowerPkg, proc) {
			return pe.ProcessName, true
		}
		// Strict runtime matching for python/node so python3-* / node-* libraries do not over-match.
		if (pkgProcMatchesAlias(proc, "python") || pkgProcMatchesAlias(proc, "uvicorn") || pkgProcMatchesAlias(proc, "gunicorn")) &&
			pkgMatchesRuntime(lowerPkg, "python") {
			return pe.ProcessName, true
		}
		if (pkgProcMatchesAlias(proc, "node") || pkgProcMatchesAlias(proc, "nodejs")) &&
			pkgMatchesRuntime(lowerPkg, "node") {
			return pe.ProcessName, true
		}
		// Match RPM/Debian java-*-openjdk packages when java is listening.
		if pkgProcMatchesAlias(proc, "java") && strings.Contains(lowerPkg, "-openjdk") {
			return pe.ProcessName, true
		}
		for pkgPrefix, procNames := range servicePackageAliases {
			matchedPkg := false
			switch pkgPrefix {
			case "php", "postgres", "postgresql", "mysql", "mariadb", "apache", "openjdk", "erlang", "samba", "varnish", "redis", "openssh", "nginx":
				matchedPkg = pkgTokenHasBoundaryOrDigit(lowerPkg, pkgPrefix)
			default:
				matchedPkg = pkgTokenHasBoundary(lowerPkg, pkgPrefix)
			}
			if matchedPkg {
				for _, pn := range procNames {
					if pkgProcMatchesAlias(proc, pn) {
						return pe.ProcessName, true
					}
				}
			}
		}
	}
	return "", false
}

// vulnNormalizeGoVersion strips ` X:...` GOEXPERIMENT suffixes and normalizes
// Go toolchain version strings to SemVer (e.g. "go1.23rc1" -> "1.23.0-rc.1",
// "go1.23beta2" -> "1.23.0-beta.2", "go1.23" -> "1.23.0").
func vulnNormalizeGoVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.IndexAny(s, " \t"); idx > 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "go")
	s = strings.TrimPrefix(s, "v")
	if m := vulnReGoPre.FindStringSubmatch(s); len(m) == 6 {
		patch := m[3]
		if patch == "" {
			patch = "0"
		}
		return fmt.Sprintf("%s.%s.%s-%s.%s", m[1], m[2], patch, m[4], m[5])
	}
	if m := vulnReGoTwoPart.FindStringSubmatch(s); len(m) == 3 {
		return m[1] + "." + m[2] + ".0"
	}
	return s
}

func extractGoModuleRefs(info *debug.BuildInfo, ageDays float64) []PackageRef {
	var refs []PackageRef
	if info == nil {
		return nil
	}
	if info.GoVersion != "" {
		if normVer := vulnNormalizeGoVersion(info.GoVersion); normVer != "" {
			refs = append(refs, PackageRef{
				Name:      "stdlib",
				Version:   normVer,
				Ecosystem: "Go",
				BinaryAge: ageDays,
			})
		}
	}
	if info.Main.Path != "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
		refs = append(refs, PackageRef{
			Name:      info.Main.Path,
			Version:   info.Main.Version,
			Ecosystem: "Go",
			BinaryAge: ageDays,
		})
	}
	for _, dep := range info.Deps {
		effective := dep
		if dep.Replace != nil {
			effective = dep.Replace
		}
		if effective.Path == "" || effective.Version == "" || effective.Version == "(devel)" {
			continue
		}
		refs = append(refs, PackageRef{
			Name:      effective.Path,
			Version:   effective.Version,
			Ecosystem: "Go",
			BinaryAge: ageDays,
		})
	}
	return refs
}

// InspectGoBinary parses embedded Go buildinfo from an ELF binary path without executing it.
func InspectGoBinary(binPath string) ([]PackageRef, error) {
	info, err := buildinfo.ReadFile(binPath)
	if err != nil {
		return nil, err
	}
	var ageDays float64
	if fi, err := os.Stat(binPath); err == nil {
		ageDays = round2(time.Since(fi.ModTime()).Hours() / 24.0)
	}
	return extractGoModuleRefs(info, ageDays), nil
}

func mergeServiceNames(a, b string) string {
	var out []string
	seen := make(map[string]struct{})
	addList := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			key := strings.ToLower(p)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, p)
		}
	}
	addList(a)
	addList(b)
	return strings.Join(out, ",")
}

var (
	pkgPatchCmdMu       sync.RWMutex
	pkgPatchLookPathFn  = execsafe.LookPath
	pkgPatchCmdRunnerFn = execsafe.Run
)

func getPkgPatchCmdHooks() (func(string) (string, error), func(context.Context, []string, string, ...string) ([]byte, error)) {
	pkgPatchCmdMu.RLock()
	lookFn := pkgPatchLookPathFn
	runFn := pkgPatchCmdRunnerFn
	pkgPatchCmdMu.RUnlock()
	if lookFn == nil {
		lookFn = execsafe.LookPath
	}
	if runFn == nil {
		runFn = execsafe.Run
	}
	return lookFn, runFn
}

// CheckPackagePatch inspects whether apt/apk/dnf/yum has an upgrade candidate for pkgName.
func CheckPackagePatch(ctx context.Context, pkgName string) (string, error) {
	pkgName = strings.TrimSpace(pkgName)
	if pkgName == "" || strings.HasPrefix(pkgName, "-") {
		return "", fmt.Errorf("invalid package name %q", pkgName)
	}
	lookPath, runCmd := getPkgPatchCmdHooks()
	if _, err := lookPath("apt-cache"); err == nil {
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		out, err := runCmd(cmdCtx, []string{"apt-cache"}, "apt-cache", execsafe.WithEndOfOptions([]string{"policy"}, pkgName)...)
		cancel()
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
	}
	if _, err := lookPath("apk"); err == nil {
		cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
		out, err := runCmd(cmdCtx, []string{"apk"}, "apk", execsafe.WithEndOfOptions([]string{"policy"}, pkgName)...)
		cancel()
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
	}
	for _, bin := range []string{"dnf", "yum"} {
		if _, err := lookPath(bin); err == nil {
			cmdCtx, cancel := context.WithTimeout(ctx, vulnPkgCmdTimeout)
			out, _ := runCmd(cmdCtx, []string{"dnf", "yum"}, bin, execsafe.WithEndOfOptions([]string{"list", "--showduplicates"}, pkgName)...)
			cancel()
			if len(out) > 0 {
				return strings.TrimSpace(string(out)), nil
			}
		}
	}
	return "no supported package manager (apt-cache/apk/dnf/yum) available", nil
}

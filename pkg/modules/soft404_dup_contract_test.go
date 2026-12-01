package modules

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// privateSoft404Helper matches a module's own soft-404 fingerprint helper. The
// shared one is modkit.FingerprintNotFound / (*modkit.NotFoundFingerprint).Matches.
var privateSoft404Helper = regexp.MustCompile(`(?m)^func (?:\(m \*Module\) )?(?:fingerprint404|get404Hash)\(`)

// privateSoft404Allowlist is every module package that still carries a private
// soft-404 fingerprint. It may only shrink: migrate a module to
// modkit.FingerprintNotFound, then delete its line. A new module must use the
// shared helper and can never be added here.
var privateSoft404Allowlist = map[string]bool{
	"active/aspnet_service_exposure":       true,
	"active/backup_file_discovery":         true,
	"active/cms_installer_exposure":        true,
	"active/common_directory_listing":      true,
	"active/django_admin_exposure":         true,
	"active/django_debug_toolbar_exposure": true,
	"active/drupal_misconfig":              true,
	"active/express_debug_probe":           true,
	"active/express_directory_listing":     true,
	"active/fastapi_docs_exposure":         true,
	"active/firebase_misconfig":            true,
	"active/java_appserver_console":        true,
	"active/java_sensitive_files":          true,
	"active/joomla_misconfig":              true,
	"active/js_devserver_exposure":         true,
	"active/laravel_admin_exposure":        true,
	"active/laravel_devtool_exposure":      true,
	"active/laravel_ignition_rce":          true,
	"active/laravel_misconfig":             true,
	"active/laravel_sensitive_files":       true,
	"active/magento_misconfig":             true,
	"active/php_composer_exposure":         true,
	"active/php_debug_exposure":            true,
	"active/php_framework_debug":           true,
	"active/php_path_info_misconfig":       true,
	"active/php_source_disclosure":         true,
	"active/rails_action_mailbox_probe":    true,
	"active/rails_active_storage_probe":    true,
	"active/sensitive_file_discovery":      true,
	"active/spring_boot_admin_exposure":    true,
	"active/spring_cloud_config_exposure":  true,
	"active/spring_data_rest_exposure":     true,
	"active/spring_debug_exposure":         true,
	"active/spring_gateway_exposure":       true,
	"active/spring_h2_console_exposure":    true,
	"active/spring_jolokia_exposure":       true,
	"active/symfony_misconfig":             true,
	"active/tomcat_manager_exposure":       true,
	"active/wp_misconfig":                  true,
}

// TestPrivateSoft404FingerprintsOnlyShrink walks the non-test Go files under
// pkg/modules and holds the set of packages that define a private soft-404
// fingerprint equal to privateSoft404Allowlist: a new copy fails, and so does
// an allowlist entry whose copy is gone.
func TestPrivateSoft404FingerprintsOnlyShrink(t *testing.T) {
	found := map[string]bool{}
	scanned := 0
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		if privateSoft404Helper.Match(src) {
			found[filepath.ToSlash(filepath.Dir(path))] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk pkg/modules: %v", err)
	}
	if scanned < 300 {
		t.Fatalf("scanned only %d Go files under pkg/modules; walk root is wrong", scanned)
	}

	var problems []string
	for pkg := range found {
		if !privateSoft404Allowlist[pkg] {
			problems = append(problems, pkg+": defines a private soft-404 fingerprint; use modkit.FingerprintNotFound and (*modkit.NotFoundFingerprint).Matches")
		}
	}
	for pkg := range privateSoft404Allowlist {
		if !found[pkg] {
			problems = append(problems, pkg+": no longer defines a private soft-404 fingerprint; delete it from privateSoft404Allowlist")
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
}

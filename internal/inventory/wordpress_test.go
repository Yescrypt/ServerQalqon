package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadWordPress(t *testing.T) {
	files := map[string]string{
		"wp-includes/version.php":                   "<?php\n/* $wp_version = '1.0'; */\n$wp_version = '6.8.1';\n",
		"wp-content/plugins/akismet/akismet.php":    "<?php\n/**\n * Plugin Name: Akismet\n * Version: 5.3 */\n" + strings.Repeat("x", 20<<10),
		"wp-content/plugins/akismet/class.php":      "<?php\n",
		"wp-content/plugins/other/main.php":         "<?php\r\n/*\r\nPlugin Name: Other\r\nVersion:  2.0-beta \r\n*/\r\n",
		"wp-content/plugins/hello.php":              "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\n*/",
		"wp-content/plugins/oneline/a.php":          "<?php /* Plugin Name: One\rVersion: 3.1\r*/",
		"wp-content/plugins/index.php":              "<?php // Silence is golden.",
		"wp-content/themes/twentyfifteen/style.css": "/*\nTheme Name: Twenty Fifteen\nVersion: 4.0\n*/",
		"wp-content/themes/index.php":               "<?php",
	}
	found := Read(t.Context(), testFolder(t, files))
	const want = "wordpress@6.8.1 akismet@5.3 hello-dolly@1.7.2 oneline@3.1 other@2.0-beta twentyfifteen@4.0"
	if len(found) != 1 || versions(found[0]) != want || found[0].Incomplete() || found[0].Packages[5].Ecosystem != ecosystemWPTheme {
		t.Fatalf("%+v", found)
	}
	// What cannot be read is told.
	files["wp-content/plugins/noversion/noversion.php"] = "<?php\n/* \nPlugin Name: X\n*/"
	dir := testFolder(t, files)
	if err := os.Symlink("/etc", filepath.Join(dir.Name(), "wp-content/plugins/outside")); err != nil {
		t.Fatal(err)
	}
	if found := Read(t.Context(), dir); !found[0].Incomplete() || versions(found[0]) != want {
		t.Errorf("%+v", found)
	}
	empty := Read(t.Context(), testFolder(t, map[string]string{"wp-includes/version.php": "<?php"}))
	if len(empty) != 1 || !empty[0].Incomplete() || empty[0].Source != "" {
		t.Errorf("%+v", empty)
	}
}

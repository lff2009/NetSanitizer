package mitm

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestWatchSetMatchesHongguoAdBucket(t *testing.T) {
	dir := t.TempDir()
	content := "# name\thost\tpath\tquery\n" +
		"hongguo-ad-bucket-v0f0753\t^v[0-9a-z_-]+-reading-video[a-z0-9_.-]*\\.qznovelvod\\.com$\t/video/tos/cn/tos-cn-v-0f0753/\t-\n" +
		"hongguo-ad-bucket-v0f0753-strong\t^v[0-9a-z_-]+-reading-video[a-z0-9_.-]*\\.qznovelvod\\.com$\t/video/tos/cn/tos-cn-v-0f0753/\teid=45056;er=0;ds=3\n"
	if err := os.WriteFile(filepath.Join(dir, "99-hongguo-ad-watch.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	w := newWatchSet(dir)
	rules, errs := w.reload()
	if rules != 2 || errs != 0 {
		t.Fatalf("rules=%d errs=%d", rules, errs)
	}

	adURL := "https://v5-ex-reading-video-a.qznovelvod.com/39f3197451f60476a89f2a1ec8237cdf/6b22dc65/video/tos/cn/tos-cn-v-0f0753/oo5lGForEIfQgS6aOofGkO1UJnqsqDNPAgXFBb/?a=8662&ch=0&cr=7&dr=0&er=0&eid=45056&ds=3&feature_id=a7cf5e93891b50e2b3f1f5b65d3df7cc"
	u, _ := url.Parse(adURL)
	r, ok := w.match("v5-ex-reading-video-a.qznovelvod.com", u)
	if !ok || r.Name != "hongguo-ad-bucket-v0f0753-strong" {
		t.Fatalf("ad URL match=%v rule=%q", ok, r.Name)
	}

	contentURL := "https://v5-ex-reading-video-a.qznovelvod.com/aa37358b9ff57418dde77d97ba431733/6b22f816/video/tos/cn/tos-cn-v-6fcc8e/oc78fIEd/?a=8662&er=1&eid=70656&ds=6&feature_id=e866eb167df606545eaa6ee23fb719c3"
	u2, _ := url.Parse(contentURL)
	if _, ok := w.match("v5-ex-reading-video-a.qznovelvod.com", u2); ok {
		t.Fatalf("content URL must not match")
	}
}

func TestWatchSetRejectsInvalidLines(t *testing.T) {
	dir := t.TempDir()
	content := "missing-fields\t^v.*\n" +
		"bad-regex\t[\t/path\t-\n" +
		"good\t^v.*\\.example\\.com$\t/video/\t-\n"
	if err := os.WriteFile(filepath.Join(dir, "watch.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	w := newWatchSet(dir)
	rules, errs := w.reload()
	if rules != 1 || errs != 2 {
		t.Fatalf("rules=%d errs=%d, want 1,2", rules, errs)
	}
	u, _ := url.Parse("https://v1.example.com/video/abc?x=1")
	if _, ok := w.match("v1.example.com", u); !ok {
		t.Fatalf("good rule should match")
	}
}

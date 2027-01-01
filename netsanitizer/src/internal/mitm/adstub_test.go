package mitm

import "testing"

func TestIsIqiyiAdCreative(t *testing.T) {
	cases := []struct {
		name  string
		host  string
		path  string
		query string
		want  bool
	}{
		{
			name:  "前贴素材 f4v 空 tvid",
			host:  "bdcdnct.inter.71edge.com",
			path:  "/videos/other/20261019/cb/dc/67241bd352d3d3cfd8a784f5a1c43eca.f4v",
			query: "dis_dz=CT-ZheJiang_WenZhou&qdv=3&cross-domain=1&qd_tvid=&qd_p=&qd_index=&cphc=arta",
			want:  true,
		},
		{
			name:  "正片分片带 tvid 不命中",
			host:  "gdctyunct.inter.71edge.com",
			path:  "/videos/vts/20261214/f2/7d/f943df27a54e3f249235d5006c21a8cf.ts",
			query: "qd_idx=111F_&qd_tvid=8181790838232400&qd_index=vod",
			want:  false,
		},
		{
			name:  "v0 分片同素材目录但非 other 不命中",
			host:  "gdctyunct.inter.71edge.com",
			path:  "/videos/v0/20261215/51/0a/a60827de7ef6d7082839c5b673d4819f.m4s",
			query: "qd_tvid=&qd_index=",
			want:  false,
		},
		{
			// 实测 2027-01-01 播放页：广告素材直接挂在 pcw-data.video.iqiyi.com
			// 的 /videos/other/ 下，query 只有 pv / cross-domain，没有 qd_tvid。
			name:  "pcw-data 上的 other 素材命中",
			host:  "pcw-data.video.iqiyi.com",
			path:  "/videos/other/20260731/2a/9b/60a260faa2cfe14dda191a2e3d0535d4.f4v",
			query: "pv=0.1&cross-domain=1",
			want:  true,
		},
		{
			name:  "pcw-data 上的正片 dash 不命中",
			host:  "pcw-data.video.iqiyi.com",
			path:  "/dash?tvid=8181790838232400",
			query: "tvid=8181790838232400&bid=600",
			want:  false,
		},
		{
			name:  "other 目录带数字 tvid 仍命中（路径已足够区分正片）",
			host:  "bdcdnct.inter.71edge.com",
			path:  "/videos/other/20261211/30/19/cd7ec349da78c236130672ca29efc849.f4v",
			query: "qd_tvid=8181790838232400",
			want:  true,
		},
		{
			name:  "非爱奇艺主机不命中",
			host:  "example.com",
			path:  "/videos/other/a.f4v",
			query: "qd_tvid=&qd_index=",
			want:  false,
		},
	}
	for _, c := range cases {
		if got := isIqiyiAdCreative(c.host, c.path, c.query); got != c.want {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

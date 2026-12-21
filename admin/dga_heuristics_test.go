package main

import "testing"

func TestIsLikelyFalsePositiveDGAGuards(t *testing.T) {
	fps := []struct {
		domain     string
		confidence float64
	}{
		{"mefo1.zdf.de.sky.as.apps_de.sky.zdf", 0.95},
		{"unagi-eu.amazon.com.sky.as.apps_prime.video", 0.95},
		{"prod-eu-1-linchpin.lp.xcal.tv", 0.92},
		{"global.wetfs.insights.video.a2z.com", 0.95},
		{"d111111abcdef8.cloudfront.net", 0.95},
		{"stream.akamaized.net", 0.93},
		{"blessjelly.loclx.io", 0.85},
		{"app.trycloudflare.com", 0.90},
		{"node.tailnet.ts.net", 0.94},
		{"ohttp-relay-safebrowsing-android.example.com", 0.90},
	}
	for _, tc := range fps {
		if !isLikelyFalsePositiveDGA(tc.domain, tc.confidence) {
			t.Errorf("expected %q (conf %.2f) to be treated as likely DGA false positive", tc.domain, tc.confidence)
		}
	}

	realDGA := []struct {
		domain     string
		confidence float64
	}{
		{"xk93m2q8z71p4v.xyz", 0.95},
		{"q7w8e9r0t1y2u3i4.cfd", 0.93},
		{"zxcvb9876qwert.top", 0.92},
	}
	for _, tc := range realDGA {
		if isLikelyFalsePositiveDGA(tc.domain, tc.confidence) {
			t.Errorf("expected %q (conf %.2f) NOT to be treated as false positive", tc.domain, tc.confidence)
		}
	}
}

func TestIsLikelyFalsePositiveDGALabel(t *testing.T) {
	if !isLikelyFalsePositiveDGALabel("ohttp-relay-safebrowsing-android") {
		t.Error("expected multi-hyphenated label to be skipped")
	}
	if !isLikelyFalsePositiveDGALabel("0123456789abcdef0123456789abcdef") {
		t.Error("expected 32-char hex label to be skipped")
	}
	if isLikelyFalsePositiveDGALabel("xk93m2q8z71p4v") {
		t.Error("expected random alphanumeric label NOT to be skipped")
	}
}

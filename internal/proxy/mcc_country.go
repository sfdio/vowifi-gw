package proxy

import "strings"

var mccToCountry = map[string]string{
	"202": "gr", "204": "nl", "206": "be", "208": "fr", "212": "mc", "213": "ad",
	"214": "es", "216": "hu", "218": "ba", "219": "hr", "220": "rs", "222": "it",
	"226": "ro", "228": "ch", "230": "cz", "231": "sk", "232": "at", "234": "gb",
	"235": "gb", "238": "dk", "240": "se", "242": "no", "244": "fi", "246": "lt",
	"247": "lv", "248": "ee", "250": "ru", "255": "ua", "257": "by", "259": "md",
	"260": "pl", "262": "de", "266": "gi", "268": "pt", "270": "lu", "272": "ie",
	"274": "is", "276": "al", "278": "mt", "280": "cy", "282": "ge", "283": "am",
	"284": "bg", "286": "tr", "288": "fo", "290": "gl", "292": "sm", "293": "si",
	"294": "mk", "295": "li", "297": "me",
	"302": "ca", "310": "us", "311": "us", "312": "us", "313": "us", "314": "us",
	"315": "us", "316": "us", "330": "pr", "334": "mx", "338": "jm", "342": "bb",
	"362": "cw", "368": "cu", "370": "do", "372": "ht",
	"400": "az", "401": "kz", "402": "bt", "404": "in", "405": "in", "410": "pk",
	"412": "af", "413": "lk", "414": "mm", "415": "lb", "416": "jo", "418": "iq",
	"419": "kw", "420": "sa", "421": "ye", "422": "om", "424": "ae", "425": "il",
	"426": "bh", "427": "qa", "428": "mn", "429": "np", "430": "ae", "431": "ae",
	"432": "ir", "434": "uz", "436": "tj", "437": "kg", "438": "tm",
	"440": "jp", "441": "jp", "450": "kr", "452": "vn", "454": "hk", "455": "mo",
	"456": "kh", "457": "la", "460": "cn", "461": "cn", "466": "tw", "467": "kp",
	"470": "bd", "472": "mv",
	"502": "my", "505": "au", "510": "id", "514": "tl", "515": "ph", "520": "th",
	"525": "sg", "528": "bn", "530": "nz", "536": "nr", "537": "pg", "542": "fj",
	"602": "eg", "603": "dz", "604": "ma", "605": "tn", "621": "ng", "639": "ke",
	"655": "za",
	"704": "gt", "716": "pe", "722": "ar", "724": "br", "730": "cl", "732": "co",
	"734": "ve", "736": "bo", "740": "ec", "744": "py", "748": "uy",
}

func MCCCountry(mcc string) string {
	return mccToCountry[strings.TrimSpace(mcc)]
}

var countryKeywords = []struct {
	code     string
	keywords []string
}{
	{"hk", []string{"🇭🇰", "hong kong", "hongkong", "香港", "hkt", "hkbn", "hgc", "cmi"}},
	{"tw", []string{"🇹🇼", "taiwan", "台湾", "台灣", "hinet", "taipei"}},
	{"jp", []string{"🇯🇵", "japan", "tokyo", "osaka", "日本"}},
	{"sg", []string{"🇸🇬", "singapore", "新加坡"}},
	{"kr", []string{"🇰🇷", "korea", "seoul", "韩国", "韓國"}},
	{"us", []string{"🇺🇸", "united states", "usa", "los angeles", "san jose", "seattle", "new york", "dallas", "chicago", "美国", "美國"}},
	{"gb", []string{"🇬🇧", "united kingdom", "london", "britain", "英国", "英國"}},
	{"de", []string{"🇩🇪", "germany", "frankfurt", "德国", "德國"}},
	{"fr", []string{"🇫🇷", "france", "paris", "法国", "法國"}},
	{"nz", []string{"🇳🇿", "new zealand", "auckland", "新西兰", "紐西蘭"}},
	{"au", []string{"🇦🇺", "australia", "sydney", "melbourne", "澳大利亚", "澳洲"}},
	{"ca", []string{"🇨🇦", "canada", "toronto", "vancouver", "加拿大"}},
	{"ph", []string{"🇵🇭", "philippines", "manila", "菲律宾", "菲律賓"}},
	{"th", []string{"🇹🇭", "thailand", "bangkok", "泰国"}},
	{"my", []string{"🇲🇾", "malaysia", "kuala lumpur", "马来西亚"}},
	{"nl", []string{"🇳🇱", "netherlands", "amsterdam", "荷兰"}},
}

var knownISO2 = map[string]string{
	"hk": "hk", "tw": "tw", "jp": "jp", "sg": "sg", "kr": "kr",
	"us": "us", "usa": "us", "gb": "gb", "uk": "gb", "de": "de",
	"fr": "fr", "nz": "nz", "au": "au", "ca": "ca", "ph": "ph",
	"th": "th", "my": "my", "nl": "nl",
}

func DetectCountryHint(name string) string {
	low := strings.ToLower(name)
	for _, entry := range countryKeywords {
		for _, kw := range entry.keywords {
			if strings.Contains(low, kw) {
				return entry.code
			}
		}
	}
	// Match standalone ISO2/ISO3 tokens like "US-LA", "SG-Node", "London-GB".
	tokens := strings.FieldsFunc(low, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	for _, tok := range tokens {
		if code, ok := knownISO2[tok]; ok {
			return code
		}
	}
	return ""
}

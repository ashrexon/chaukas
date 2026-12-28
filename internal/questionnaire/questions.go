package questionnaire

import "github.com/ashrexon/chaukas/internal/model"

type Question struct {
	ID        string
	English   string
	Hindi     string
	Important bool
}

var questions = []Question{
	{ID: "EAM.1", English: "Do you keep an up-to-date list of office devices, software, and important information, and mark sensitive items?", Hindi: "क्या आप कार्यालय के उपकरणों, सॉफ़्टवेयर और ज़रूरी जानकारी की नई सूची रखते हैं और संवेदनशील चीज़ें पहचानते हैं?"},
	{ID: "EAM.2", English: "Do you track equipment from purchase and deployment through its use, location, current status, condition, and safe retirement?", Hindi: "क्या आप उपकरण की खरीद और इस्तेमाल शुरू होने से लेकर उसके उपयोग, जगह, मौजूदा स्थिति, हालत और सुरक्षित रूप से हटाने तक का रिकॉर्ड रखते हैं?"},
	{ID: "NES.1", English: "Are the office network firewall and each computer's firewall turned on and reviewed?", Hindi: "क्या कार्यालय के नेटवर्क और हर कंप्यूटर का फ़ायरवॉल चालू है और उसकी जाँच होती है?", Important: true},
	{ID: "NES.2", English: "Does office Wi-Fi use WPA2/WPA3 and a strong password, changed router defaults, separate guest access, a hidden network name where supported, and disabled auto-connect to open/public Wi-Fi?", Hindi: "क्या कार्यालय का वाई-फ़ाई WPA2/WPA3 और मज़बूत पासवर्ड इस्तेमाल करता है, राउटर की डिफ़ॉल्ट सेटिंग बदली गई है, मेहमानों का नेटवर्क अलग है, जहाँ संभव हो नेटवर्क का नाम छिपा है और खुले/सार्वजनिक वाई-फ़ाई से अपने-आप जुड़ना बंद है?", Important: true},
	{ID: "NES.3", English: "When staff connect from outside, do they use an encrypted VPN and multi-factor sign-in?", Hindi: "क्या कर्मचारी बाहर से जुड़ते समय एन्क्रिप्टेड VPN और बहु-कारक लॉगिन का उपयोग करते हैं?", Important: true},
	{ID: "NES.4", English: "Does your email domain have SPF, DKIM, and DMARC set up and checked?", Hindi: "क्या आपके ईमेल डोमेन पर SPF, DKIM और DMARC लगाए और जाँचे गए हैं?"},
	{ID: "EMS.1", English: "Do office computers use licensed, supported, regularly updated security protection, and do you keep the operating system's built-in protection on?", Hindi: "क्या कार्यालय के कंप्यूटरों पर लाइसेंस वाला, समर्थित और नियमित रूप से अपडेट सुरक्षा उपाय है, और ऑपरेटिंग सिस्टम की अपनी सुरक्षा चालू रखी जाती है?", Important: true},
	{ID: "EMS.2", English: "Do you use approved, properly licensed software and limit who can install it?", Hindi: "क्या आप स्वीकृत और लाइसेंस वाला सॉफ़्टवेयर इस्तेमाल करते हैं और इंस्टॉल करने का अधिकार सीमित रखते हैं?"},
	{ID: "EMS.3", English: "Has someone subscribed to CERT-In Cyber Swachhta Kendra alerts and do they review its advice?", Hindi: "क्या किसी ने CERT-In साइबर स्वच्छता केंद्र की चेतावनियों के लिए सदस्यता ली है और उसकी सलाह देखता है?"},
	{ID: "EMS.4", English: "Do you control USB drives and other removable storage, including limiting automatic start?", Hindi: "क्या आप USB ड्राइव और अन्य हटाने योग्य स्टोरेज को नियंत्रित करते हैं, जिसमें अपने-आप चलने वाली सुविधा सीमित करना भी शामिल है?", Important: true},
	{ID: "SC.1", English: "Do you have an approved safe setup guide for the computers, network equipment, browsers, and business apps you use?", Hindi: "क्या आपके कंप्यूटर, नेटवर्क उपकरण, ब्राउज़र और व्यावसायिक ऐप के लिए स्वीकृत सुरक्षित सेटअप नियम हैं?"},
	{ID: "SC.2", English: "Do you turn off computer features, services, ports, and apps that the office does not need?", Hindi: "क्या आप कंप्यूटर की वे सुविधाएँ, सेवाएँ, पोर्ट और ऐप बंद रखते हैं जिनकी कार्यालय को ज़रूरत नहीं है?", Important: true},
	{ID: "SC.3", English: "Before using a new system, do you remove unused software and change default passwords and settings?", Hindi: "नई प्रणाली इस्तेमाल करने से पहले क्या आप बेकार सॉफ़्टवेयर हटाते और डिफ़ॉल्ट पासवर्ड व सेटिंग बदलते हैं?", Important: true},
	{ID: "PM.1", English: "Are operating systems, applications, and device firmware updated regularly, including important security fixes?", Hindi: "क्या ऑपरेटिंग सिस्टम, ऐप और उपकरणों का फ़र्मवेयर नियमित रूप से अपडेट होता है, जिनमें ज़रूरी सुरक्षा सुधार भी शामिल हैं?", Important: true},
	{ID: "PM.2", English: "Does someone follow software-maker and CERT-In security notices and decide what needs fixing?", Hindi: "क्या कोई व्यक्ति सॉफ़्टवेयर बनाने वाली कंपनियों और CERT-In की सुरक्षा सूचनाएँ देखकर ज़रूरी सुधार तय करता है?"},
	{ID: "IM.1", English: "Is there a written plan for reporting, containing, investigating, recovering from, and communicating about a security incident?", Hindi: "क्या सुरक्षा घटना की सूचना, रोकथाम, जाँच, बहाली और जानकारी देने के लिए लिखित योजना है?", Important: true},
	{ID: "IM.2", English: "Do you practise the incident plan and update it after lessons or changes?", Hindi: "क्या आप घटना योजना का अभ्यास करते और सीखी बातों या बदलावों के बाद उसे सुधारते हैं?"},
	{ID: "IM.3", English: "Does the responsible person know the applicable CERT-In directions, including the six-hour reporting window stated in this baseline?", Hindi: "क्या ज़िम्मेदार व्यक्ति लागू CERT-In निर्देश जानता है, जिनमें इस आधार दस्तावेज़ में बताई गई छह घंटे की रिपोर्टिंग अवधि भी शामिल है?", Important: true},
	{ID: "LM.1", English: "Are useful computer and application logs kept for at least 180 days in protected storage in India?", Hindi: "क्या कंप्यूटर और ऐप के उपयोगी लॉग भारत में सुरक्षित जगह पर कम-से-कम 180 दिन रखे जाते हैं?"},
	{ID: "LM.2", English: "Does someone monitor network activity and actions taken with administrator access?", Hindi: "क्या कोई व्यक्ति नेटवर्क गतिविधि और प्रशासक अधिकार से किए गए कामों पर लगातार नज़र रखता है?"},
	{ID: "LM.3", English: "Do you use tools to review logs and help notice and respond to security problems?", Hindi: "क्या आप लॉग की जाँच और सुरक्षा समस्या पहचानने व उसका जवाब देने के लिए उपकरण इस्तेमाल करते हैं?"},
	{ID: "AT.1", English: "Do staff and contractors get security training at least twice a year on phishing, passwords, social tricks, personal devices, safe internet use, office rules, private information, and email?", Hindi: "क्या कर्मचारियों और ठेकेदारों को साल में कम-से-कम दो बार फ़िशिंग, पासवर्ड, धोखे की तरकीबें, निजी उपकरण, सुरक्षित इंटरनेट, कार्यालय नियम, निजी जानकारी और ईमेल सुरक्षा का प्रशिक्षण मिलता है?"},
	{ID: "AT.2", English: "Do staff take part in suitable CERT-In workshops, practice exercises, or drills?", Hindi: "क्या कर्मचारी CERT-In की उपयुक्त कार्यशालाओं, अभ्यास या मॉक ड्रिल में हिस्सा लेते हैं?"},
	{ID: "TPRM.1", English: "Before choosing a supplier, do you check the security risk based on the supplier's access and importance to your work?", Hindi: "आपूर्तिकर्ता चुनने से पहले क्या आप उसके काम में पहुँच और अपने काम पर असर के अनुसार सुरक्षा जोखिम जाँचते हैं?"},
	{ID: "TPRM.2", English: "Do suppliers who handle your work agree to meet your office's basic security rules?", Hindi: "क्या आपके काम से जुड़े आपूर्तिकर्ता कार्यालय के बुनियादी सुरक्षा नियम मानने पर सहमत होते हैं?"},
	{ID: "DPBP.1", English: "Are backups made regularly, encrypted, and kept offsite or on another network, with an offline copy where possible?", Hindi: "क्या नियमित बैकअप एन्क्रिप्ट करके दूसरी जगह या अलग नेटवर्क पर रखे जाते हैं, और जहाँ संभव हो एक प्रति ऑफ़लाइन रखी जाती है?", Important: true},
	{ID: "DPBP.2", English: "Do you try restoring backups regularly and record whether the restore worked?", Hindi: "क्या आप नियमित रूप से बैकअप से डेटा वापस लाने का अभ्यास करते और उसका नतीजा लिखते हैं?", Important: true},
	{ID: "DPBP.3", English: "Is there a plan for keeping the office's most important applications running after a disruption?", Hindi: "क्या रुकावट के बाद कार्यालय के सबसे ज़रूरी ऐप चलाते रहने की योजना है?"},
	{ID: "DPBP.4", English: "Before a device or storage is reused or discarded, is its information safely erased or the media destroyed?", Hindi: "उपकरण या स्टोरेज दोबारा इस्तेमाल या नष्ट करने से पहले क्या उसमें की जानकारी सुरक्षित रूप से मिटाई या मीडिया नष्ट किया जाता है?"},
	{ID: "GC.1", English: "Is one named person responsible for security and for contacting CERT-In or regulators when needed?", Hindi: "क्या सुरक्षा और ज़रूरत पड़ने पर CERT-In या नियामक से संपर्क के लिए एक नामित व्यक्ति ज़िम्मेदार है?"},
	{ID: "GC.2", English: "Does the office have an approved security policy covering data, access, incidents, passwords, suppliers, and security reviews or audits?", Hindi: "क्या कार्यालय की स्वीकृत सुरक्षा नीति में डेटा, पहुँच, घटनाएँ, पासवर्ड, आपूर्तिकर्ता और सुरक्षा समीक्षा या ऑडिट शामिल हैं?"},
	{ID: "GC.3", English: "Do you review the security policy after important business, technology, or rule changes?", Hindi: "क्या कारोबार, तकनीक या नियमों में बड़े बदलाव के बाद सुरक्षा नीति की समीक्षा होती है?"},
	{ID: "GC.4", English: "Does someone check and act on security directions from CERT-In and relevant regulators?", Hindi: "क्या कोई व्यक्ति CERT-In और संबंधित नियामकों के सुरक्षा निर्देश देखकर उन पर काम करता है?"},
	{ID: "RPP.1", English: "Does the office require strong unique passwords, set minimum length and complexity, set a change or expiry interval, limit reuse and sharing, and review the policy against current guidance?", Hindi: "क्या कार्यालय मज़बूत और अलग पासवर्ड अनिवार्य करता है, न्यूनतम लंबाई व जटिलता और बदलने या समाप्त होने की अवधि तय करता है, दोबारा उपयोग व साझा करना रोकता है, और नीति मौजूदा मार्गदर्शन से मिलाता है?", Important: true},
	{ID: "RPP.2", English: "Do accounts lock temporarily after 3–5 failed sign-in attempts?", Hindi: "क्या 3–5 बार गलत लॉगिन के बाद खाते कुछ समय के लिए बंद हो जाते हैं?", Important: true},
	{ID: "RPP.3", English: "Is multi-factor sign-in required for important systems, administrators, and remote access?", Hindi: "क्या ज़रूरी प्रणालियों, प्रशासकों और दूर से जुड़ने के लिए बहु-कारक लॉगिन ज़रूरी है?", Important: true},
	{ID: "RPP.4", English: "Are stored passwords protected with an approved secure cryptographic hash or equivalent method?", Hindi: "क्या रखे गए पासवर्ड स्वीकृत सुरक्षित क्रिप्टोग्राफ़िक हैश या उसके बराबर तरीके से सुरक्षित हैं?"},
	{ID: "ACIM.1", English: "Does every person use their own account instead of sharing a sign-in?", Hindi: "क्या हर व्यक्ति साझा लॉगिन के बजाय अपना अलग खाता इस्तेमाल करता है?", Important: true},
	{ID: "ACIM.2", English: "Are access rights based on each person's job and limited to what that work needs?", Hindi: "क्या पहुँच के अधिकार हर व्यक्ति के काम के अनुसार हैं और उतने तक सीमित हैं जितनी उस काम को ज़रूरत है?", Important: true},
	{ID: "ACIM.3", English: "Do you review access every quarter and use a checklist to update it when someone changes role, transfers, or leaves?", Hindi: "क्या हर तिमाही पहुँच की समीक्षा होती है और पद बदलने, तबादले या नौकरी छोड़ने पर उसे बदलने के लिए सूची का उपयोग होता है?", Important: true},
	{ID: "ACIM.4", English: "Is administrator access limited to essential people, with admin, finance, and data duties separated where practical?", Hindi: "क्या प्रशासक अधिकार ज़रूरी लोगों तक सीमित हैं और जहाँ संभव हो प्रशासक, वित्त और डेटा के काम अलग रखे जाते हैं?", Important: true},
	{ID: "PS.1", English: "Are important rooms and equipment protected with suitable guards, badges or biometric checks, and entry/exit monitoring such as CCTV?", Hindi: "क्या ज़रूरी कमरों और उपकरणों की सुरक्षा के लिए गार्ड, पहचान-पत्र या बायोमेट्रिक जाँच और CCTV जैसी आने-जाने की निगरानी है?", Important: true},
	{ID: "PS.2", English: "When someone leaves, do you check that office devices and access items are returned?", Hindi: "किसी के जाने पर क्या आप कार्यालय के उपकरण और पहुँच से जुड़ी चीज़ें वापस लेने की जाँच करते हैं?"},
	{ID: "VAA.1", English: "Are business-critical systems and apps assessed by an independent outside security professional at least once a year, with fixes tracked?", Hindi: "क्या कारोबार के लिए ज़रूरी प्रणालियों और ऐप की साल में कम-से-कम एक बार स्वतंत्र बाहरी सुरक्षा विशेषज्ञ से जाँच कराकर सुधार दर्ज किए जाते हैं?", Important: true},
	{ID: "VAA.2", English: "Do you repeat security-risk reviews and shape them around the office's actual work?", Hindi: "क्या आप सुरक्षा जोखिम की समीक्षा दोहराते और उसे कार्यालय के असली काम के अनुसार करते हैं?", Important: true},
}

var quickIDs = []string{
	"EAM.1", "NES.1", "NES.2", "EMS.1", "SC.2", "PM.1", "IM.1", "LM.1",
	"DPBP.1", "DPBP.2", "RPP.1", "RPP.2", "RPP.3", "ACIM.2", "ACIM.3",
}

func All() []Question {
	copyOfQuestions := make([]Question, len(questions))
	copy(copyOfQuestions, questions)
	return copyOfQuestions
}

func ByID(id string) (Question, bool) {
	for _, question := range questions {
		if question.ID == id {
			return question, true
		}
	}
	return Question{}, false
}

func ForMode(mode model.CheckupMode) []Question {
	if mode != model.QuickCheck {
		return All()
	}
	selected := make([]Question, 0, len(quickIDs))
	for _, id := range quickIDs {
		question, ok := ByID(id)
		if ok {
			selected = append(selected, question)
		}
	}
	return selected
}

func Uncovered(mode model.CheckupMode) []Question {
	if mode != model.QuickCheck {
		return nil
	}
	selected := make(map[string]bool, len(quickIDs))
	for _, id := range quickIDs {
		selected[id] = true
	}
	var uncovered []Question
	for _, question := range questions {
		if !selected[question.ID] {
			uncovered = append(uncovered, question)
		}
	}
	return uncovered
}

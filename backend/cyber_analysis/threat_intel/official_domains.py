import re
from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any
import tldextract


@dataclass
class OfficialDomainInfo:
    is_official: bool
    tld: str
    category: str
    name: str
    intended_org: str
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# Comprehensive catalog of verified official and legally restricted domain namespaces
RESTRICTED_DOMAINS_CATALOG: Dict[str, Dict[str, str]] = {
    # 1. Government and military domains (USA, UK, India, Australia, Canada, France, Brazil, China, etc.)
    "gov": {
        "category": "Government",
        "name": "United States Government (.gov)",
        "intended_org": "Verified US government organisations",
        "description": "Restricted exclusively to verified U.S. federal, state, and local government organizations. Cannot be registered by the public.",
    },
    "mil": {
        "category": "Military",
        "name": "United States Military (.mil)",
        "intended_org": "Military organisations (USA)",
        "description": "Restricted exclusively to the United States Department of Defense and military services.",
    },
    "gov.uk": {
        "category": "Government",
        "name": "United Kingdom Government (.gov.uk)",
        "intended_org": "UK government organisations",
        "description": "Restricted exclusively to verified UK central and local government departments.",
    },
    "gov.in": {
        "category": "Government",
        "name": "Indian Government (.gov.in)",
        "intended_org": "Eligible Indian government organisations",
        "description": "Restricted exclusively to authenticated Indian union and state government entities under National Informatics Centre (NIC) oversight.",
    },
    "nic.in": {
        "category": "Government Infrastructure",
        "name": "National Informatics Centre (.nic.in)",
        "intended_org": "Indian National Informatics Centre and eligible government-related entities",
        "description": "Official infrastructure network of the Indian government's National Informatics Centre.",
    },
    "gov.au": {
        "category": "Government",
        "name": "Australian Government (.gov.au)",
        "intended_org": "Australian government entities",
        "description": "Restricted exclusively to verified Australian Commonwealth, State, and Territory government departments.",
    },
    "govt.nz": {
        "category": "Government",
        "name": "New Zealand Government (.govt.nz)",
        "intended_org": "New Zealand government entities",
        "description": "Restricted exclusively to verified New Zealand core Crown and public sector organizations.",
    },
    "gc.ca": {
        "category": "Government",
        "name": "Government of Canada (.gc.ca)",
        "intended_org": "Canadian government entities",
        "description": "Restricted exclusively to federal departments and agencies of the Government of Canada.",
    },
    "gouv.fr": {
        "category": "Government",
        "name": "French Government (.gouv.fr)",
        "intended_org": "French government entities",
        "description": "Restricted exclusively to verified French state ministries, departments, and official institutions.",
    },
    "gov.br": {
        "category": "Government",
        "name": "Brazilian Government (.gov.br)",
        "intended_org": "Brazilian government entities",
        "description": "Restricted exclusively to verified Brazilian federal, state, and municipal government bodies.",
    },
    "gov.cn": {
        "category": "Government",
        "name": "Chinese Government (.gov.cn)",
        "intended_org": "Chinese government entities",
        "description": "Restricted exclusively to authorized government organs of the People's Republic of China.",
    },
    "gov.sg": {
        "category": "Government",
        "name": "Singapore Government (.gov.sg)",
        "intended_org": "Singapore government entities",
        "description": "Restricted exclusively to verified public sector agencies and ministries of Singapore.",
    },
    "gov.za": {
        "category": "Government",
        "name": "South African Government (.gov.za)",
        "intended_org": "South African government entities",
        "description": "Restricted exclusively to verified South African government departments.",
    },

    # 2. International organisations and internet infrastructure
    "int": {
        "category": "International Organization",
        "name": "Intergovernmental Treaty Body (.int)",
        "intended_org": "Eligible intergovernmental organisations established under international treaties",
        "description": "Restricted strictly under IANA policy to treaty-based intergovernmental organizations, UN agencies, and sovereign entities.",
    },
    "arpa": {
        "category": "Internet Infrastructure",
        "name": "Address and Routing Parameter Area (.arpa)",
        "intended_org": "Internet infrastructure and technical DNS purposes",
        "description": "Core technical internet infrastructure zone managed exclusively by IANA and IETF for protocol and reverse-DNS parameters.",
    },

    # 3. Educational institutions
    "edu": {
        "category": "Education",
        "name": "US Higher Education (.edu)",
        "intended_org": "Eligible US postsecondary educational institutions",
        "description": "Restricted exclusively to accredited US postsecondary degree-granting institutions under Educause oversight.",
    },
    "ac.uk": {
        "category": "Education",
        "name": "UK Academic Institution (.ac.uk)",
        "intended_org": "Eligible UK academic institutions",
        "description": "Restricted exclusively to verified UK universities, colleges, and higher learning institutes via Jisc.",
    },
    "edu.in": {
        "category": "Education",
        "name": "Indian Educational Institution (.edu.in)",
        "intended_org": "Eligible Indian educational institutions",
        "description": "Restricted to recognized Indian schools, universities, and educational boards.",
    },
    "ac.in": {
        "category": "Education",
        "name": "Indian Academic Institution (.ac.in)",
        "intended_org": "Academic institutions (India)",
        "description": "Restricted to recognized Indian universities, colleges, and academic institutions.",
    },
    "edu.au": {
        "category": "Education",
        "name": "Australian Education (.edu.au)",
        "intended_org": "Eligible Australian educational institutions",
        "description": "Restricted exclusively to accredited Australian education and training organizations.",
    },
    "edu.sg": {
        "category": "Education",
        "name": "Singapore Education (.edu.sg)",
        "intended_org": "Eligible Singapore educational institutions",
        "description": "Restricted to recognized educational institutions registered with Singapore Ministry of Education.",
    },
    "ac.jp": {
        "category": "Education",
        "name": "Japanese Academic (.ac.jp)",
        "intended_org": "Eligible Japanese academic institutions",
        "description": "Restricted exclusively to Japanese higher education institutions, universities, and colleges under JPRS.",
    },
    "edu.cn": {
        "category": "Education",
        "name": "Chinese Education (.edu.cn)",
        "intended_org": "Eligible Chinese educational institutions",
        "description": "Restricted exclusively to accredited educational institutions under CERNET.",
    },

    # 4. Financial institutions and regulated industries
    "bank": {
        "category": "Banking & Financial Services",
        "name": "Verified Banking Institution (.bank)",
        "intended_org": "Verified banking institutions",
        "description": "Restricted exclusively to authenticated banks and retail banking institutions under strict fTLD identity verification and security requirements.",
    },
    "insurance": {
        "category": "Insurance",
        "name": "Verified Insurance Company (.insurance)",
        "intended_org": "Verified insurance companies and organisations",
        "description": "Restricted exclusively to authenticated insurance carriers and agencies under strict fTLD verification.",
    },
    "creditunion": {
        "category": "Financial Services",
        "name": "Credit Union (.creditunion)",
        "intended_org": "Eligible credit unions",
        "description": "Restricted exclusively to authenticated, chartered credit unions and associations.",
    },
    "cpa": {
        "category": "Regulated Professional",
        "name": "Certified Public Accountant (.cpa)",
        "intended_org": "Certified Public Accountants and eligible CPA firms",
        "description": "Restricted exclusively to licensed CPAs and accredited accounting firms via AICPA.",
    },
    "pharmacy": {
        "category": "Healthcare & Regulated",
        "name": "Verified Pharmacy (.pharmacy)",
        "intended_org": "Verified pharmacy-related organisations",
        "description": "Restricted exclusively to safe, verified pharmacies meeting National Association of Boards of Pharmacy (NABP) standards.",
    },
    "mutual": {
        "category": "Insurance & Mutuals",
        "name": "Mutual Organization (.mutual)",
        "intended_org": "Eligible mutual insurance organisations",
        "description": "Restricted to verified mutual insurance companies and societies.",
    },

    # 5. Strictly verified non-public / institutional registries
    "aero": {
        "category": "Aviation",
        "name": "Aviation Industry (.aero)",
        "intended_org": "Verified aviation industry organizations",
        "description": "Restricted exclusively to certified members of the global aviation community via SITA.",
    },
    "coop": {
        "category": "Cooperatives",
        "name": "Cooperative Organization (.coop)",
        "intended_org": "Verified cooperatives",
        "description": "Restricted exclusively to verified cooperatives adhering to Rochdale Principles via DotCooperation.",
    },
    "museum": {
        "category": "Culture & Heritage",
        "name": "Museum Organization (.museum)",
        "intended_org": "Accredited museums",
        "description": "Restricted exclusively to authenticated museums and cultural heritage institutions via ICOM.",
    },
    "post": {
        "category": "Postal & Logistics",
        "name": "Designated Postal Organization (.post)",
        "intended_org": "Designated national postal operators",
        "description": "Sponsored by the Universal Postal Union (UPU) exclusively for verified national postal operators.",
    },
    "ngo": {
        "category": "Non-Governmental",
        "name": "Verified Non-Governmental Organization (.ngo)",
        "intended_org": "Validated non-governmental organisations",
        "description": "Restricted exclusively to validated non-governmental organizations via Public Interest Registry.",
    },
    "ong": {
        "category": "Non-Governmental",
        "name": "Verified Non-Governmental Organization (.ong)",
        "intended_org": "Validated non-governmental organisations",
        "description": "Restricted exclusively to validated non-governmental organizations via Public Interest Registry.",
    },

    # 6. Additional verified sovereign government, judiciary & academic public-suffix zones
    "go.jp": {
        "category": "Government",
        "name": "Japanese Government (.go.jp)",
        "intended_org": "Japanese national government ministries and agencies",
        "description": "Restricted exclusively to ministries and statutory agencies of the Government of Japan via JPRS.",
    },
    "lg.jp": {
        "category": "Government",
        "name": "Japanese Local Government (.lg.jp)",
        "intended_org": "Japanese prefectural and municipal governments",
        "description": "Restricted exclusively to Japanese local public authorities.",
    },
    "ed.jp": {
        "category": "Education",
        "name": "Japanese Schools (.ed.jp)",
        "intended_org": "Primary and secondary schools in Japan",
        "description": "Restricted exclusively to accredited Japanese elementary, middle, and high schools.",
    },
    "go.kr": {
        "category": "Government",
        "name": "South Korean Government (.go.kr)",
        "intended_org": "Government of South Korea",
        "description": "Restricted exclusively to verified South Korean government bodies.",
    },
    "mil.kr": {
        "category": "Military",
        "name": "South Korean Military (.mil.kr)",
        "intended_org": "Republic of Korea Armed Forces",
        "description": "Restricted exclusively to South Korean national defense and military forces.",
    },
    "ac.kr": {
        "category": "Education",
        "name": "South Korean Academic (.ac.kr)",
        "intended_org": "Korean universities and colleges",
        "description": "Restricted exclusively to accredited South Korean universities and colleges.",
    },
    "go.id": {
        "category": "Government",
        "name": "Indonesian Government (.go.id)",
        "intended_org": "Indonesian government institutions",
        "description": "Restricted exclusively to verified Indonesian ministries and government agencies.",
    },
    "mil.id": {
        "category": "Military",
        "name": "Indonesian Military (.mil.id)",
        "intended_org": "Indonesian National Armed Forces",
        "description": "Restricted exclusively to the Indonesian National Armed Forces.",
    },
    "ac.id": {
        "category": "Education",
        "name": "Indonesian Academic (.ac.id)",
        "intended_org": "Indonesian higher education institutions",
        "description": "Restricted exclusively to accredited Indonesian universities and colleges.",
    },
    "go.th": {
        "category": "Government",
        "name": "Thai Government (.go.th)",
        "intended_org": "Royal Thai Government agencies",
        "description": "Restricted exclusively to verified Thai government agencies.",
    },
    "mi.th": {
        "category": "Military",
        "name": "Thai Military (.mi.th)",
        "intended_org": "Royal Thai Armed Forces",
        "description": "Restricted exclusively to Royal Thai Armed Forces institutions.",
    },
    "ac.th": {
        "category": "Education",
        "name": "Thai Academic (.ac.th)",
        "intended_org": "Accredited Thai universities",
        "description": "Restricted exclusively to accredited educational institutions in Thailand.",
    },
    "gv.at": {
        "category": "Government",
        "name": "Austrian Government (.gv.at)",
        "intended_org": "Austrian public authorities",
        "description": "Restricted exclusively to Austrian federal, state, and municipal public sector authorities.",
    },
    "go.ke": {
        "category": "Government",
        "name": "Kenyan Government (.go.ke)",
        "intended_org": "Kenyan ministries and agencies",
        "description": "Restricted exclusively to verified Kenyan government agencies.",
    },
    "go.tz": {
        "category": "Government",
        "name": "Tanzanian Government (.go.tz)",
        "intended_org": "Tanzanian government bodies",
        "description": "Restricted exclusively to verified Tanzanian government entities.",
    },
    "go.ug": {
        "category": "Government",
        "name": "Ugandan Government (.go.ug)",
        "intended_org": "Ugandan government bodies",
        "description": "Restricted exclusively to verified Ugandan government entities.",
    },
    "jus.br": {
        "category": "Government / Judiciary",
        "name": "Brazilian Judiciary (.jus.br)",
        "intended_org": "Brazilian Judiciary organs",
        "description": "Restricted exclusively to verified Brazilian courts and judiciary institutions.",
    },
    "leg.br": {
        "category": "Government / Legislative",
        "name": "Brazilian Legislative (.leg.br)",
        "intended_org": "Brazilian legislative bodies",
        "description": "Restricted exclusively to Brazilian federal, state, and municipal legislatures.",
    },
    "mp.br": {
        "category": "Government / Prosecution",
        "name": "Brazilian Public Prosecutor (.mp.br)",
        "intended_org": "Public Prosecutor's Office of Brazil",
        "description": "Restricted exclusively to verified Brazilian public prosecution offices.",
    },
    "def.br": {
        "category": "Government / Public Defender",
        "name": "Brazilian Public Defender (.def.br)",
        "intended_org": "Brazilian Public Defender offices",
        "description": "Restricted exclusively to verified Brazilian public defender institutions.",
    },
    "gov.hk": {
        "category": "Government",
        "name": "Hong Kong Government (.gov.hk)",
        "intended_org": "Hong Kong SAR Government",
        "description": "Restricted exclusively to verified Hong Kong SAR government bureaux and departments.",
    },
    "gov.tw": {
        "category": "Government",
        "name": "Taiwan Government (.gov.tw)",
        "intended_org": "Taiwan government bodies",
        "description": "Restricted exclusively to verified government agencies in Taiwan.",
    },
    "edu.tw": {
        "category": "Education",
        "name": "Taiwan Education (.edu.tw)",
        "intended_org": "Accredited educational institutions in Taiwan",
        "description": "Restricted exclusively to recognized Taiwanese schools and universities.",
    },

    # 7. India-specific restricted domain extensions
    "mil.in": {
        "category": "Military",
        "name": "Indian Military (.mil.in)",
        "intended_org": "Indian military",
        "description": "Restricted exclusively to Indian armed forces and Ministry of Defence organizations.",
    },
    "res.in": {
        "category": "Research",
        "name": "Indian Research Institution (.res.in)",
        "intended_org": "Research institutions",
        "description": "Restricted exclusively to recognized scientific and industrial research bodies in India (e.g. CSIR, DRDO, ISRO).",
    },
    "ernet.in": {
        "category": "Education & Research",
        "name": "Education and Research Network (.ernet.in)",
        "intended_org": "Educational and research networking",
        "description": "Official Indian National Educational and Research Network under MeitY.",
    },
    "bank.in": {
        "category": "Banking",
        "name": "Indian Banking Sector (.bank.in)",
        "intended_org": "Banking sector",
        "description": "Restricted exclusively to verified banks licensed under the Reserve Bank of India.",
    },
    "coop.in": {
        "category": "Cooperatives",
        "name": "Indian Cooperative Organization (.coop.in)",
        "intended_org": "Cooperative organisations",
        "description": "Restricted to registered cooperative societies and federations in India.",
    },

    # 8. Law enforcement — restricted to verified police & public safety bodies
    "police": {
        "category": "Law Enforcement",
        "name": "Verified Police / Law Enforcement (.police)",
        "intended_org": "Verified law enforcement and police organizations",
        "description": "Restricted exclusively to authenticated law enforcement agencies and police departments under strict fTLD identity verification.",
    },
    "police.uk": {
        "category": "Law Enforcement",
        "name": "United Kingdom Police (.police.uk)",
        "intended_org": "UK police forces",
        "description": "Restricted exclusively to verified UK police forces and law enforcement organizations.",
    },
    "mod.uk": {
        "category": "Military",
        "name": "UK Ministry of Defence (.mod.uk)",
        "intended_org": "UK Ministry of Defence and armed forces",
        "description": "Restricted exclusively to the UK Ministry of Defence and its affiliated agencies.",
    },
    "nhs.uk": {
        "category": "Healthcare (National)",
        "name": "UK National Health Service (.nhs.uk)",
        "intended_org": "NHS trusts and health organizations",
        "description": "Restricted exclusively to verified NHS trusts and health organizations in the United Kingdom.",
    },
    "sch.uk": {
        "category": "Education",
        "name": "UK Schools (.sch.uk)",
        "intended_org": "Registered UK schools",
        "description": "Restricted to registered primary and secondary schools in the United Kingdom.",
    },
    "parliament.uk": {
        "category": "Government",
        "name": "UK Parliament (.parliament.uk)",
        "intended_org": "UK Parliament and its bodies",
        "description": "Restricted exclusively to the UK Parliament and its official bodies.",
    },

    # 9. Spanish-language and Latin-American government suffixes
    "gob": {
        "category": "Government",
        "name": "Spanish-Speaking Government (.gob)",
        "intended_org": "Verified Spanish-language government entities",
        "description": "Restricted to verified government entities in Spanish-speaking jurisdictions (e.g. Argentina, Mexico). Equivalent to .gov for these countries.",
    },
    "gob.mx": {
        "category": "Government",
        "name": "Mexican Government (.gob.mx)",
        "intended_org": "Mexican government entities",
        "description": "Restricted exclusively to verified Mexican federal and state government agencies.",
    },
    "gob.ar": {
        "category": "Government",
        "name": "Argentine Government (.gob.ar)",
        "intended_org": "Argentine government entities",
        "description": "Restricted exclusively to verified Argentine national and provincial government entities.",
    },
    "gob.es": {
        "category": "Government",
        "name": "Spanish Government (.gob.es)",
        "intended_org": "Spanish government entities",
        "description": "Restricted exclusively to verified Spanish central and regional government entities.",
    },
    "gob.cl": {
        "category": "Government",
        "name": "Chilean Government (.gob.cl)",
        "intended_org": "Chilean government entities",
        "description": "Restricted exclusively to verified Chilean government agencies.",
    },
    "gob.pe": {
        "category": "Government",
        "name": "Peruvian Government (.gob.pe)",
        "intended_org": "Peruvian government entities",
        "description": "Restricted exclusively to verified Peruvian government institutions.",
    },
    "gob.ve": {
        "category": "Government",
        "name": "Venezuelan Government (.gob.ve)",
        "intended_org": "Venezuelan government entities",
        "description": "Restricted exclusively to verified Venezuelan government institutions.",
    },
    "gob.ec": {
        "category": "Government",
        "name": "Ecuadorian Government (.gob.ec)",
        "intended_org": "Ecuadorian government entities",
        "description": "Restricted exclusively to verified Ecuadorian national and local government entities.",
    },
    "gob.bo": {
        "category": "Government",
        "name": "Bolivian Government (.gob.bo)",
        "intended_org": "Bolivian government entities",
        "description": "Restricted exclusively to verified Bolivian government institutions.",
    },

    # 10. Additional country government domains
    "gov.ie": {
        "category": "Government",
        "name": "Irish Government (.gov.ie)",
        "intended_org": "Irish government entities",
        "description": "Restricted exclusively to verified Irish government departments and agencies.",
    },
    "gov.nz": {
        "category": "Government",
        "name": "New Zealand Government (.gov.nz)",
        "intended_org": "New Zealand government entities",
        "description": "Restricted exclusively to verified New Zealand government agencies.",
    },
    "gov.my": {
        "category": "Government",
        "name": "Malaysian Government (.gov.my)",
        "intended_org": "Malaysian government entities",
        "description": "Restricted exclusively to verified Malaysian government entities.",
    },
    "gov.ph": {
        "category": "Government",
        "name": "Philippine Government (.gov.ph)",
        "intended_org": "Philippine government entities",
        "description": "Restricted exclusively to verified Philippine government agencies.",
    },
    "gov.pk": {
        "category": "Government",
        "name": "Pakistani Government (.gov.pk)",
        "intended_org": "Pakistani government entities",
        "description": "Restricted exclusively to verified Pakistani government institutions.",
    },
    "gov.bd": {
        "category": "Government",
        "name": "Bangladeshi Government (.gov.bd)",
        "intended_org": "Bangladeshi government entities",
        "description": "Restricted exclusively to verified Bangladeshi government entities.",
    },
    "gov.lk": {
        "category": "Government",
        "name": "Sri Lankan Government (.gov.lk)",
        "intended_org": "Sri Lankan government entities",
        "description": "Restricted exclusively to verified Sri Lankan government institutions.",
    },
    "gov.gh": {
        "category": "Government",
        "name": "Ghanaian Government (.gov.gh)",
        "intended_org": "Ghanaian government entities",
        "description": "Restricted exclusively to verified Ghanaian government agencies.",
    },
    "gov.ng": {
        "category": "Government",
        "name": "Nigerian Government (.gov.ng)",
        "intended_org": "Nigerian government entities",
        "description": "Restricted exclusively to verified Nigerian federal and state government entities.",
    },
    "gov.ke": {
        "category": "Government",
        "name": "Kenyan Government (.gov.ke)",
        "intended_org": "Kenyan government entities",
        "description": "Restricted exclusively to verified Kenyan government departments.",
    },
    "gov.et": {
        "category": "Government",
        "name": "Ethiopian Government (.gov.et)",
        "intended_org": "Ethiopian government entities",
        "description": "Restricted exclusively to verified Ethiopian government entities.",
    },
    "gov.eg": {
        "category": "Government",
        "name": "Egyptian Government (.gov.eg)",
        "intended_org": "Egyptian government entities",
        "description": "Restricted exclusively to verified Egyptian government institutions.",
    },
    "gov.il": {
        "category": "Government",
        "name": "Israeli Government (.gov.il)",
        "intended_org": "Israeli government entities",
        "description": "Restricted exclusively to verified Israeli government entities.",
    },
    "gov.tr": {
        "category": "Government",
        "name": "Turkish Government (.gov.tr)",
        "intended_org": "Turkish government entities",
        "description": "Restricted exclusively to verified Turkish government entities.",
    },
    "gov.sa": {
        "category": "Government",
        "name": "Saudi Arabian Government (.gov.sa)",
        "intended_org": "Saudi Arabian government entities",
        "description": "Restricted exclusively to verified Saudi Arabian government institutions.",
    },
    "gov.ae": {
        "category": "Government",
        "name": "UAE Government (.gov.ae)",
        "intended_org": "UAE government entities",
        "description": "Restricted exclusively to verified United Arab Emirates government entities.",
    },
    "gov.kw": {
        "category": "Government",
        "name": "Kuwaiti Government (.gov.kw)",
        "intended_org": "Kuwaiti government entities",
        "description": "Restricted exclusively to verified Kuwaiti government institutions.",
    },
    "gov.jo": {
        "category": "Government",
        "name": "Jordanian Government (.gov.jo)",
        "intended_org": "Jordanian government entities",
        "description": "Restricted exclusively to verified Jordanian government entities.",
    },
    "gov.iq": {
        "category": "Government",
        "name": "Iraqi Government (.gov.iq)",
        "intended_org": "Iraqi government entities",
        "description": "Restricted exclusively to verified Iraqi government institutions.",
    },

    # 11. Additional military ccTLDs
    "mil.au": {
        "category": "Military",
        "name": "Australian Military (.mil.au)",
        "intended_org": "Australian Defence Force",
        "description": "Restricted exclusively to the Australian Defence Force and its affiliated agencies.",
    },
    "mil.nz": {
        "category": "Military",
        "name": "New Zealand Military (.mil.nz)",
        "intended_org": "New Zealand Defence Force",
        "description": "Restricted exclusively to the New Zealand Defence Force.",
    },
    "mil.br": {
        "category": "Military",
        "name": "Brazilian Military (.mil.br)",
        "intended_org": "Brazilian Armed Forces",
        "description": "Restricted exclusively to the Brazilian Armed Forces and Ministry of Defence.",
    },
    "mil.cn": {
        "category": "Military",
        "name": "Chinese Military (.mil.cn)",
        "intended_org": "People's Liberation Army",
        "description": "Restricted exclusively to the People's Liberation Army of China.",
    },

    # 12. Additional educational ccTLDs
    "ac.nz": {
        "category": "Education",
        "name": "New Zealand Academic (.ac.nz)",
        "intended_org": "New Zealand academic institutions",
        "description": "Restricted exclusively to recognized New Zealand universities and academic institutions.",
    },
    "edu.my": {
        "category": "Education",
        "name": "Malaysian Education (.edu.my)",
        "intended_org": "Eligible Malaysian educational institutions",
        "description": "Restricted to recognized Malaysian universities and educational bodies.",
    },
    "edu.ph": {
        "category": "Education",
        "name": "Philippine Education (.edu.ph)",
        "intended_org": "Eligible Philippine educational institutions",
        "description": "Restricted to recognized Philippine universities and educational bodies.",
    },
    "edu.pk": {
        "category": "Education",
        "name": "Pakistani Education (.edu.pk)",
        "intended_org": "Eligible Pakistani educational institutions",
        "description": "Restricted to recognized Pakistani universities and educational institutions.",
    },
    "edu.bd": {
        "category": "Education",
        "name": "Bangladeshi Education (.edu.bd)",
        "intended_org": "Eligible Bangladeshi educational institutions",
        "description": "Restricted to recognized Bangladeshi universities and colleges.",
    },
    "edu.ng": {
        "category": "Education",
        "name": "Nigerian Education (.edu.ng)",
        "intended_org": "Eligible Nigerian educational institutions",
        "description": "Restricted to accredited Nigerian universities and educational institutions.",
    },
    "edu.gh": {
        "category": "Education",
        "name": "Ghanaian Education (.edu.gh)",
        "intended_org": "Eligible Ghanaian educational institutions",
        "description": "Restricted to accredited Ghanaian universities and colleges.",
    },
    "edu.za": {
        "category": "Education",
        "name": "South African Education (.edu.za)",
        "intended_org": "Eligible South African educational institutions",
        "description": "Restricted to recognized South African universities and colleges.",
    },
    "edu.br": {
        "category": "Education",
        "name": "Brazilian Education (.edu.br)",
        "intended_org": "Eligible Brazilian educational institutions",
        "description": "Restricted exclusively to accredited Brazilian higher education institutions.",
    },
    "ac.za": {
        "category": "Education",
        "name": "South African Academic (.ac.za)",
        "intended_org": "South African academic institutions",
        "description": "Restricted exclusively to recognized South African universities and academic institutions.",
    },
    "ac.ke": {
        "category": "Education",
        "name": "Kenyan Academic (.ac.ke)",
        "intended_org": "Kenyan academic institutions",
        "description": "Restricted exclusively to recognized Kenyan universities and academic institutions.",
    },
    "ac.ug": {
        "category": "Education",
        "name": "Ugandan Academic (.ac.ug)",
        "intended_org": "Ugandan academic institutions",
        "description": "Restricted exclusively to recognized Ugandan universities and academic institutions.",
    },
    "ac.tz": {
        "category": "Education",
        "name": "Tanzanian Academic (.ac.tz)",
        "intended_org": "Tanzanian academic institutions",
        "description": "Restricted exclusively to recognized Tanzanian universities.",
    },

    # 13. Financial regulatory ccTLDs
    "fin.ec": {
        "category": "Financial Services",
        "name": "Ecuadorian Financial Regulator (.fin.ec)",
        "intended_org": "Ecuadorian financial institutions",
        "description": "Restricted to regulated financial institutions in Ecuador.",
    },

    # 14. Health and pharmaceutical
    "health.nz": {
        "category": "Healthcare (National)",
        "name": "New Zealand Health (.health.nz)",
        "intended_org": "New Zealand health sector organizations",
        "description": "Restricted to verified New Zealand government health organizations.",
    },
}

# Backward-compatibility alias
RESTRICTED_TLDS = RESTRICTED_DOMAINS_CATALOG

# Regex patterns for country-code and multi-level official suffixes worldwide
CC_OFFICIAL_PATTERNS = [
    # Government ccTLD patterns (.gov.*, .gob.*, .gouv.*, .govt.*, .go.*, .gv.*, .gc.ca, .lg.jp, .jus.*, .leg.*, .jud.*)
    (
        re.compile(r"^(gov|gob|gouv|govt|go|gv|gc|fed|state|lg|jus|leg|jud|mp)\.[a-z]{2,3}(\.[a-z]{2})?$", re.IGNORECASE),
        "Government",
        "Official Government Domain",
        "Verified national or regional government entities",
        "Restricted to verified national or regional government entities. Cannot be registered by the general public.",
    ),
    (
        re.compile(r"^[a-z0-9-]+\.(gov|gob|gouv|govt|go|gv)\.[a-z]{2,3}$", re.IGNORECASE),
        "Government",
        "Official Government Domain",
        "Verified government entities",
        "Restricted to verified government entities in relevant jurisdiction.",
    ),
    (
        re.compile(r"^nic\.[a-z]{2,3}$", re.IGNORECASE),
        "Government Infrastructure",
        "National Informatics Centre / Official Registry",
        "Government-related NIC infrastructure",
        "Restricted to official governmental informatics network.",
    ),
    # Law enforcement / Police ccTLD patterns (.police.*)
    (
        re.compile(r"^police\.[a-z]{2,3}(\.[a-z]{2})?$", re.IGNORECASE),
        "Law Enforcement",
        "Official Law Enforcement Domain",
        "Verified police and law enforcement agencies",
        "Restricted exclusively to verified police and law enforcement agencies. Cannot be registered by the public.",
    ),
    # Military ccTLD patterns (.mil.*, .mod.*, .def.*, .mi.*)
    (
        re.compile(r"^(mil|mod|def|mi)\.[a-z]{2,3}(\.[a-z]{2})?$", re.IGNORECASE),
        "Military",
        "Official Military / Armed Forces",
        "Military organisations",
        "Restricted exclusively to verified military and defense forces. Cannot be registered by the public.",
    ),
    # Educational ccTLD patterns (.edu.*, .ac.*, .ed.*)
    (
        re.compile(r"^(edu|ac|ed)\.[a-z]{2,3}(\.[a-z]{2})?$", re.IGNORECASE),
        "Education",
        "Accredited Educational / Academic Institution",
        "Eligible academic and educational institutions",
        "Restricted exclusively to accredited universities, colleges, and academic institutions.",
    ),
]


def check_official_domain(hostname_or_url: str) -> Optional[OfficialDomainInfo]:
    """Check if a hostname or URL belongs to an official, restricted TLD that cannot be registered by the public.

    Args:
        hostname_or_url: Hostname (e.g. 'irs.gov', 'chase.bank', 'ox.ac.uk', 'isro.gov.in') or full URL.

    Returns:
        OfficialDomainInfo if matched, or None.
    """
    if not hostname_or_url or not isinstance(hostname_or_url, str):
        return None

    raw = hostname_or_url.strip().lower()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip(".")

    if not raw:
        return None

    # 1. Exact or suffix match against RESTRICTED_DOMAINS_CATALOG
    for suffix, info in RESTRICTED_DOMAINS_CATALOG.items():
        if raw == suffix or raw.endswith("." + suffix):
            return OfficialDomainInfo(
                is_official=True,
                tld=suffix,
                category=info["category"],
                name=info["name"],
                intended_org=info["intended_org"],
                description=info["description"],
            )

    # 2. Check tldextract suffix
    extracted = tldextract.extract(raw)
    suffix = extracted.suffix.lower().strip(".")
    if suffix in RESTRICTED_DOMAINS_CATALOG:
        info = RESTRICTED_DOMAINS_CATALOG[suffix]
        return OfficialDomainInfo(
            is_official=True,
            tld=suffix,
            category=info["category"],
            name=info["name"],
            intended_org=info["intended_org"],
            description=info["description"],
        )

    # 3. Check multi-level regex patterns
    for pattern, cat, name, org, desc in CC_OFFICIAL_PATTERNS:
        if pattern.match(suffix):
            return OfficialDomainInfo(
                is_official=True,
                tld=suffix,
                category=cat,
                name=f"{name} (.{suffix})",
                intended_org=org,
                description=desc,
            )

    # 4. Check hostname split parts for custom regional patterns
    parts = raw.split(".")
    if len(parts) >= 2:
        last_two = f"{parts[-2]}.{parts[-1]}"
        for pattern, cat, name, org, desc in CC_OFFICIAL_PATTERNS:
            if pattern.match(last_two):
                return OfficialDomainInfo(
                    is_official=True,
                    tld=last_two,
                    category=cat,
                    name=f"{name} (.{last_two})",
                    intended_org=org,
                    description=desc,
                )

    return None

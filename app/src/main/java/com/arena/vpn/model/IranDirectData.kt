package com.arena.vpn.model

/**
 * Iran Direct-Bypass domain set — curated from
 * https://github.com/v2fly/domain-list-community (MIT)
 * `category-ir` + all `category-*-ir` sub-lists (bank/bourse/gov/media/news/payment/shopping/social/tech/travel/...).
 * `.ir` wildcard is already covered by `bypassDomesticIr`; this set only stores non-.ir Iranian services
 * (e.g. digikala.com, snapp.ir via packages) so they stay Direct / نیم‌بها when Data Saver is on.
 * Generated 2026-11-24 from 356 domains; 162 non-.ir curated after de-duplication.
 * License: MIT (v2fly) — attribution kept here, no code copied.
 */
object IranDirectData {
    val directBypassDomains: Set<String> = setOf(
        "7sobh.com", "abanbroker.com", "abantether.com", "abrarnews.com",
        "abrha.net", "afranet.com", "agri-bank.com", "agrieng.org",
        "ansarbank.com", "arman-ati.com", "arvancloud.com", "arzex.io",
        "asanpardakht.com", "asanpardakht.net", "asriran.com", "bahmanbroker.com",
        "bale.ai", "behpardakht.com", "beytoote.com", "bimeh.com",
        "bimehasia.com", "bimeonline.com", "bit24.cash", "bitbarg.me",
        "bkisecurities.com", "blogfa.com", "blogsky.com", "blubank.com",
        "bmibourse.com", "bourseiness.com", "bt-broker.com", "cafebazaar.org",
        "cinematicket.org", "dana-insurance.com", "danabroker.com", "datisnetwork.com",
        "dayins.com", "dekapost.com", "digi-kala.com", "digikala.com",
        "digikalabusiness.com", "digikalajet.com", "digistyle.com", "donya-e-eqtesad.com",
        "ebtekarnews.com", "eghtesadnews.com", "eitaa.com", "emofid.com",
        "etminansahm.com", "ettelaat.com", "exir.io", "faradars.org",
        "fararu.com", "farhad-exchange.com", "farsroid.com", "financialtribune.com",
        "flightio.com", "gap.im", "gaplication.com", "hafezbourse.com",
        "hawzahnews.com", "hibank24.com", "ipnumberia.com", "iran-newspaper.com",
        "iraneconomist.com", "iranlms.org", "iranmobile.org", "iranserver.com",
        "irfarabi.com", "janebi.com", "jibitex.com", "jobinja.com",
        "jobinjacdn.com", "karnameh.com", "khabarvarzeshi.com", "khodro45.com",
        "khorasannews.com", "loxblog.com", "mahex.com", "maktabkhooneh.org",
        "maskanbourse.com", "mehrnews.com", "mellatbroker.com", "mellatinsurance.com",
        "melodify.app", "melodify.pw", "melotar.com", "mihanwebhost.com",
        "mofidonline.com", "mrbilit.com", "mydigipay.com", "neshan.org",
        "newdars.com", "niniban.com", "ninisite.com", "niniweblog.com",
        "novinbourse.com", "novininsurance.com", "oibroker.com", "ok-ex.io",
        "omidsahm.com", "ompfinex.com", "p30download.com", "parsian-bank.com",
        "parsine.com", "parsonline.com", "parspack.com", "pazhnetwork.com",
        "picofile.com", "pishgaman.net", "podro.com", "qodsna.com",
        "quera.org", "ramzinex.com", "resalat-news.com", "rozblog.com",
        "saat24.com", "saderatbourse.com", "sahandbroker.com", "saipacorp.com",
        "samanbourse.com", "sanjesh.org", "sarmayex.com", "sarzamindownload.com",
        "sb24.com", "sdbhouse.com", "sepahbourse.com", "setare.com",
        "sharif.edu", "sheypoor.com", "signalpardazgroup.com", "sinainsurance.com",
        "skyroom.online", "smshooshmand.com", "sobhanehonline.com", "softgozar.com",
        "srttu.edu", "tabdeal.org", "tadbirgar.com", "talarebourse.com",
        "tap30.services", "tap33.me", "tapsi.cab", "tasnimnews.com",
        "tebyan.net", "tehrantimes.com", "tejaratnews.com", "telewebion.net",
        "tetherland.com", "tgju.org", "tipaxco.com", "toplearn.com",
        "torob.com", "vandar.app", "vandar.io", "varzesh3.com",
        "virasty.com", "webinarplus.online", "weswap.digital", "yasdl.com",
        "zarinpal.com", "zhaket.com",
    )

    /**
     * Extra Iran-specific ad/telemetry domains from v2fly `category-ads-ir` + `category-ads` subset,
     * merged into Shroudly builtin list when Data Saver is on. Keeps external blocklist download optional.
     */
    val extraAdDomains: Set<String> = setOf(
        "adivery.com", "adivery.ir", "kaprila.com", "najva.com",
        "sabavision.com", "tapsell.ir", "yektanet.com",
    )
    val extraAdDomainsCount: Int get() = extraAdDomains.size
    val directBypassCount: Int get() = directBypassDomains.size
}

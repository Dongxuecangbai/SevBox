package com.secbox.tool;

/** 版本与身份常量：以后改版本只动这一处。 */
final class Cfg {

    static final String VERSION = "8.3.6";

    /** 抓页面用的 UA（伪装成浏览器，避免被拦）。 */
    static final String UA = "SecBox/" + VERSION + " (authorized-security-testing)";

    /** 演练/靶场用的 UA。 */
    static final String DRILL_UA = "SecBox-Drill/" + VERSION;

    /** 中继鉴权；留空表示不发这个头。对外分发源码前记得清掉。 */
    static final String RELAY_KEY = "";   // 自己部署中继时填这里，别把真值提交上来

    private Cfg() { }
}

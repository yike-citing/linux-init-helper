use crate::models::{
    EsxiSoapBootstrapReq, EsxiSoapBootstrapRes, WinRmBootstrapReq, WinRmBootstrapRes,
};
use anyhow::Result;

// ==================== Pure XML Helpers for ESXi vSphere SOAP (/sdk) ====================

pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn xml_unescape(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// 命名空间无关的 XML 标签文本提取（匹配 `<tag>`、`<ns:tag>`、`<tag attr="...">`）
pub fn extract_xml_tag_text(xml: &str, local_tag: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(lt_rel) = xml[i..].find('<') else {
            break;
        };
        let lt = i + lt_rel;
        if xml[lt..].starts_with("</") || xml[lt..].starts_with("<?") || xml[lt..].starts_with("<!")
        {
            i = lt + 1;
            continue;
        }
        let Some(gt_rel) = xml[lt..].find('>') else {
            break;
        };
        let gt = lt + gt_rel;
        let open_inner = xml[lt + 1..gt].trim();
        let self_closing = open_inner.ends_with('/');
        let tag_full = open_inner
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");
        let tag_local = tag_full.rsplit(':').next().unwrap_or(tag_full);
        if tag_local == local_tag && !self_closing {
            // 查找匹配的闭合标签 `</local_tag>` 或 `</prefix:local_tag>`
            let search_start = gt + 1;
            let mut scan = search_start;
            while let Some(close_rel) = xml[scan..].find("</") {
                let close_pos = scan + close_rel;
                let Some(close_gt_rel) = xml[close_pos..].find('>') else {
                    break;
                };
                let close_name = xml[close_pos + 2..close_pos + close_gt_rel].trim();
                let close_local = close_name.rsplit(':').next().unwrap_or(close_name);
                if close_local == local_tag {
                    return Some(xml_unescape(xml[search_start..close_pos].trim()));
                }
                scan = close_pos + 2;
            }
        }
        i = gt + 1;
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct EsxiServiceRefs {
    pub session_manager: String,
    pub property_collector: String,
    pub root_folder: String,
}

#[derive(Debug, Clone, Default)]
pub struct EsxiSoapFault {
    pub faultcode: String,
    pub faultstring: String,
    pub is_restricted_version: bool,
    pub is_invalid_login: bool,
    pub is_already_running: bool,
    pub is_already_stopped: bool,
}

/// 从多个 `Set-Cookie` 响应头中筛选并提取 `vmware_soap_session=...`（去除尾部 `\0` 并忽略无关 Cookie）
pub fn extract_vmware_soap_session_cookie(set_cookie_headers: &[String]) -> Option<String> {
    let mut found: Option<String> = None;
    for raw in set_cookie_headers {
        let cleaned = raw.trim_end_matches('\0').trim();
        let first_pair = cleaned.split(';').next().unwrap_or("").trim();
        if first_pair
            .to_ascii_lowercase()
            .starts_with("vmware_soap_session=")
        {
            let val = first_pair
                .split_once('=')
                .map(|(_, v)| v.trim())
                .unwrap_or("");
            if !val.is_empty() {
                found = Some(first_pair.to_string());
            }
        }
    }
    found
}

pub fn build_retrieve_service_content_xml() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:RetrieveServiceContent>
      <vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this>
    </vim25:RetrieveServiceContent>
  </soapenv:Body>
</soapenv:Envelope>"#
        .to_string()
}

pub fn build_login_xml(session_manager: &str, username: &str, password: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:Login>
      <vim25:_this type="SessionManager">{sm}</vim25:_this>
      <vim25:userName>{u}</vim25:userName>
      <vim25:password>{p}</vim25:password>
    </vim25:Login>
  </soapenv:Body>
</soapenv:Envelope>"#,
        sm = xml_escape(session_manager),
        u = xml_escape(username),
        p = xml_escape(password)
    )
}

pub fn build_retrieve_service_system_xml(property_collector: &str, host_moref: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:RetrieveProperties>
      <vim25:_this type="PropertyCollector">{pc}</vim25:_this>
      <vim25:specSet>
        <vim25:propSet>
          <vim25:type>HostSystem</vim25:type>
          <vim25:pathSet>configManager.serviceSystem</vim25:pathSet>
        </vim25:propSet>
        <vim25:objectSet>
          <vim25:obj type="HostSystem">{host}</vim25:obj>
        </vim25:objectSet>
      </vim25:specSet>
    </vim25:RetrieveProperties>
  </soapenv:Body>
</soapenv:Envelope>"#,
        pc = xml_escape(property_collector),
        host = xml_escape(host_moref)
    )
}

pub fn build_service_action_xml(service_system: &str, service_id: &str, enable: bool) -> String {
    let action = if enable { "StartService" } else { "StopService" };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:{action}>
      <vim25:_this type="HostServiceSystem">{ss}</vim25:_this>
      <vim25:id>{sid}</vim25:id>
    </vim25:{action}>
  </soapenv:Body>
</soapenv:Envelope>"#,
        action = action,
        ss = xml_escape(service_system),
        sid = xml_escape(service_id)
    )
}

pub fn build_logout_xml(session_manager: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:Logout>
      <vim25:_this type="SessionManager">{sm}</vim25:_this>
    </vim25:Logout>
  </soapenv:Body>
</soapenv:Envelope>"#,
        sm = xml_escape(session_manager)
    )
}

pub fn parse_service_content_refs(xml: &str) -> EsxiServiceRefs {
    EsxiServiceRefs {
        session_manager: extract_xml_tag_text(xml, "sessionManager")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ha-sessionmgr".to_string()),
        property_collector: extract_xml_tag_text(xml, "propertyCollector")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ha-property-collector".to_string()),
        root_folder: extract_xml_tag_text(xml, "rootFolder")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ha-folder-root".to_string()),
    }
}

pub fn parse_service_system_moref(xml: &str) -> Option<String> {
    if let Some(val) = extract_xml_tag_text(xml, "val") {
        let v = val.trim();
        if !v.is_empty() && !v.contains('<') {
            return Some(v.to_string());
        }
    }
    extract_xml_tag_text(xml, "serviceSystem").filter(|s| !s.is_empty())
}

pub fn parse_soap_fault(xml: &str) -> Option<EsxiSoapFault> {
    if !xml.contains("Fault") && !xml.contains("faultstring") {
        return None;
    }
    let faultstring = extract_xml_tag_text(xml, "faultstring").unwrap_or_default();
    let faultcode = extract_xml_tag_text(xml, "faultcode").unwrap_or_default();
    if faultstring.is_empty() && faultcode.is_empty() {
        return None;
    }
    let lower = xml.to_ascii_lowercase();
    let is_restricted_version = lower.contains("restrictedversion")
        || lower.contains("current license or esxi version prohibits");
    let is_invalid_login = lower.contains("invalidlogin")
        || lower.contains("incorrect user name or password");
    let is_already_running = lower.contains("already running");
    let is_already_stopped = lower.contains("already stopped")
        || (lower.contains("not running") && !lower.contains("already running"));

    Some(EsxiSoapFault {
        faultcode,
        faultstring,
        is_restricted_version,
        is_invalid_login,
        is_already_running,
        is_already_stopped,
    })
}

pub fn format_esxi_fault_result(
    host: &str,
    enable_ssh: bool,
    fault: &EsxiSoapFault,
) -> EsxiSoapBootstrapRes {
    if fault.is_restricted_version {
        return EsxiSoapBootstrapRes {
            ok: false,
            ssh_running: false,
            restricted_free_license: true,
            message: format!(
                "检测到 ESXi 免费版 (Free Hypervisor) 许可证限制（vSphere API 只读，SOAP 返回 RestrictedVersion）。\n\
请手动打开浏览器访问 https://{}/ui → 使用 root 登录 → 主机 → 操作 → 服务 → 启用安全 Shell (SSH)，然后再连接。",
                host.trim()
            ),
        };
    }
    if fault.is_invalid_login {
        return EsxiSoapBootstrapRes {
            ok: false,
            ssh_running: false,
            restricted_free_license: false,
            message: format!(
                "ESXi vSphere SOAP 登录被拒绝：用户名或密码错误（{}）",
                fault.faultstring
            ),
        };
    }
    let already_in_target_state = if enable_ssh {
        fault.is_already_running
    } else {
        fault.is_already_stopped
    };
    if already_in_target_state {
        return EsxiSoapBootstrapRes {
            ok: true,
            ssh_running: enable_ssh,
            restricted_free_license: false,
            message: if enable_ssh {
                "ESXi TSM-SSH 服务此前已处于运行状态，可直接通过 SSH 连接".to_string()
            } else {
                "ESXi TSM-SSH 服务此前已处于停止状态".to_string()
            },
        };
    }
    EsxiSoapBootstrapRes {
        ok: false,
        ssh_running: false,
        restricted_free_license: false,
        message: format!(
            "ESXi vSphere SOAP 调用失败 ({}): {}",
            fault.faultcode, fault.faultstring
        ),
    }
}

// ==================== Windows Native WinHTTP FFI Client (Zero 3rd-party HTTP Crates) ====================

#[cfg(target_os = "windows")]
mod winhttp_soap {
    use anyhow::{Context, Result};
    use std::ffi::c_void;

    type HINTERNET = *mut c_void;

    const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_OPTION_SECURITY_FLAGS: u32 = 31;
    const SECURITY_FLAG_IGNORE_UNKNOWN_CA: u32 = 0x0000_0100;
    const SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE: u32 = 0x0000_0200;
    const SECURITY_FLAG_IGNORE_CERT_CN_INVALID: u32 = 0x0000_1000;
    const SECURITY_FLAG_IGNORE_CERT_DATE_INVALID: u32 = 0x0000_2000;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_SET_COOKIE: u32 = 43;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpOpen(
            psz_agent: *const u16,
            dw_access_type: u32,
            psz_proxy: *const u16,
            psz_proxy_bypass: *const u16,
            dw_flags: u32,
        ) -> HINTERNET;
        fn WinHttpSetTimeouts(
            h_internet: HINTERNET,
            n_resolve_timeout: i32,
            n_connect_timeout: i32,
            n_send_timeout: i32,
            n_receive_timeout: i32,
        ) -> i32;
        fn WinHttpConnect(
            h_session: HINTERNET,
            pswz_server_name: *const u16,
            n_server_port: u16,
            dw_reserved: u32,
        ) -> HINTERNET;
        fn WinHttpOpenRequest(
            h_connect: HINTERNET,
            pwsz_verb: *const u16,
            pwsz_object_name: *const u16,
            pwsz_version: *const u16,
            pwsz_referrer: *const u16,
            ppwsz_accept_types: *const *const u16,
            dw_flags: u32,
        ) -> HINTERNET;
        fn WinHttpSetOption(
            h_internet: HINTERNET,
            dw_option: u32,
            lp_buffer: *const c_void,
            dw_buffer_length: u32,
        ) -> i32;
        fn WinHttpSendRequest(
            h_request: HINTERNET,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            lp_optional: *const c_void,
            dw_optional_length: u32,
            dw_total_length: u32,
            dw_context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(h_request: HINTERNET, lp_reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(
            h_request: HINTERNET,
            dw_info_level: u32,
            pwsz_name: *const u16,
            lp_buffer: *mut c_void,
            lpdw_buffer_length: *mut u32,
            lpdw_index: *mut u32,
        ) -> i32;
        fn WinHttpQueryDataAvailable(h_request: HINTERNET, lpdw_number_of_bytes: *mut u32) -> i32;
        fn WinHttpReadData(
            h_request: HINTERNET,
            lp_buffer: *mut c_void,
            dw_number_of_bytes_to_read: u32,
            lpdw_number_of_bytes_read: *mut u32,
        ) -> i32;
        fn WinHttpCloseHandle(h_internet: HINTERNET) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    struct WinHttpHandle(HINTERNET);
    impl Drop for WinHttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct SoapHttpClient {
        // Rust 按字段声明顺序 drop：必须先关闭子句柄 connect，再关闭父句柄 _session
        connect: WinHttpHandle,
        _session: WinHttpHandle,
        cookie: Option<String>,
    }

    pub struct SoapHttpResp {
        pub status_code: u32,
        pub body: String,
    }

    impl SoapHttpClient {
        pub fn new(host: &str, port: u16) -> Result<Self> {
            let ua = to_wide_nul("LinuxInitTool/0.5.0");
            let session = unsafe {
                WinHttpOpen(
                    ua.as_ptr(),
                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                )
            };
            if session.is_null() {
                anyhow::bail!("WinHttpOpen 初始化失败 (GetLastError={})", unsafe {
                    GetLastError()
                });
            }
            let session_h = WinHttpHandle(session);
            unsafe {
                WinHttpSetTimeouts(session_h.0, 5000, 8000, 10000, 15000);
            }

            let host_clean = host.trim().trim_start_matches('[').trim_end_matches(']');
            let host_w = to_wide_nul(host_clean);
            let connect = unsafe { WinHttpConnect(session_h.0, host_w.as_ptr(), port, 0) };
            if connect.is_null() {
                anyhow::bail!(
                    "WinHttpConnect 无法连接 {}:{} (GetLastError={})",
                    host_clean,
                    port,
                    unsafe { GetLastError() }
                );
            }
            Ok(Self {
                connect: WinHttpHandle(connect),
                _session: session_h,
                cookie: None,
            })
        }

        pub fn post_soap(&mut self, xml_body: &str) -> Result<SoapHttpResp> {
            let verb = to_wide_nul("POST");
            let path = to_wide_nul("/sdk");
            let req = unsafe {
                WinHttpOpenRequest(
                    self.connect.0,
                    verb.as_ptr(),
                    path.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    WINHTTP_FLAG_SECURE,
                )
            };
            if req.is_null() {
                anyhow::bail!("WinHttpOpenRequest 失败 (GetLastError={})", unsafe {
                    GetLastError()
                });
            }
            let req_h = WinHttpHandle(req);

            // 跳过 ESXi 默认自签 HTTPS 证书校验（校验 WinHttpSetOption 返回值）
            let sec_flags: u32 = SECURITY_FLAG_IGNORE_UNKNOWN_CA
                | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
                | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
                | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
            let set_opt_ok = unsafe {
                WinHttpSetOption(
                    req_h.0,
                    WINHTTP_OPTION_SECURITY_FLAGS,
                    &sec_flags as *const u32 as *const c_void,
                    std::mem::size_of::<u32>() as u32,
                )
            };
            if set_opt_ok == 0 {
                anyhow::bail!(
                    "WinHttpSetOption 配置自签证书选项失败 (GetLastError={})",
                    unsafe { GetLastError() }
                );
            }

            let mut headers = String::from(
                "Content-Type: text/xml; charset=utf-8\r\nSOAPAction: \"urn:vim25/6.0\"\r\n",
            );
            if let Some(ref ck) = self.cookie {
                headers.push_str(&format!("Cookie: {}\r\n", ck));
            }
            let headers_w = to_wide_nul(&headers);
            let headers_len = (headers_w.len().saturating_sub(1)) as u32;
            let body_bytes = xml_body.as_bytes();

            let sent = unsafe {
                WinHttpSendRequest(
                    req_h.0,
                    headers_w.as_ptr(),
                    headers_len,
                    body_bytes.as_ptr() as *const c_void,
                    body_bytes.len() as u32,
                    body_bytes.len() as u32,
                    0,
                )
            };
            if sent == 0 {
                anyhow::bail!(
                    "发送 ESXi HTTPS SOAP 请求失败 (GetLastError={})，请检查 443 端口连通性",
                    unsafe { GetLastError() }
                );
            }

            let recvd = unsafe { WinHttpReceiveResponse(req_h.0, std::ptr::null_mut()) };
            if recvd == 0 {
                anyhow::bail!(
                    "接收 ESXi SOAP 响应超时或失败 (GetLastError={})",
                    unsafe { GetLastError() }
                );
            }

            // 读取 HTTP 状态码
            let mut status_code: u32 = 0;
            let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
            unsafe {
                WinHttpQueryHeaders(
                    req_h.0,
                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                    std::ptr::null(),
                    &mut status_code as *mut u32 as *mut c_void,
                    &mut status_len,
                    std::ptr::null_mut(),
                );
            }

            // 循环枚举全部 Set-Cookie 响应头，仅保留/更新 vmware_soap_session= 并去除尾部 \0
            let mut set_cookies: Vec<String> = Vec::new();
            let mut ck_idx: u32 = 0;
            for _ in 0..64 {
                let mut ck_buf = vec![0u16; 1024];
                let mut ck_len: u32 = (ck_buf.len() * 2) as u32;
                let mut has_ck = unsafe {
                    WinHttpQueryHeaders(
                        req_h.0,
                        WINHTTP_QUERY_SET_COOKIE,
                        std::ptr::null(),
                        ck_buf.as_mut_ptr() as *mut c_void,
                        &mut ck_len,
                        &mut ck_idx,
                    )
                };
                if has_ck == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_INSUFFICIENT_BUFFER && ck_len > 0 && ck_len <= 65536 {
                        ck_buf.resize((ck_len as usize).div_ceil(2), 0);
                        ck_len = (ck_buf.len() * 2) as u32;
                        has_ck = unsafe {
                            WinHttpQueryHeaders(
                                req_h.0,
                                WINHTTP_QUERY_SET_COOKIE,
                                std::ptr::null(),
                                ck_buf.as_mut_ptr() as *mut c_void,
                                &mut ck_len,
                                &mut ck_idx,
                            )
                        };
                        if has_ck == 0 {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if ck_len >= 2 {
                    let words = (ck_len as usize / 2).min(ck_buf.len());
                    let trimmed_words = ck_buf[..words]
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(words);
                    let raw_ck = String::from_utf16_lossy(&ck_buf[..trimmed_words]);
                    set_cookies.push(raw_ck);
                }
            }
            if let Some(session_ck) = super::extract_vmware_soap_session_cookie(&set_cookies) {
                self.cookie = Some(session_ck);
            }

            // 读取完整响应体（上限 2MB；任何底层读取失败直接 bail，防止截断 XML 被误判为成功）
            let mut resp_bytes = Vec::new();
            loop {
                let mut avail: u32 = 0;
                if unsafe { WinHttpQueryDataAvailable(req_h.0, &mut avail) } == 0 {
                    anyhow::bail!(
                        "WinHttpQueryDataAvailable 读取 ESXi SOAP 响应失败 (GetLastError={})",
                        unsafe { GetLastError() }
                    );
                }
                if avail == 0 {
                    break;
                }
                let to_read = (avail as usize).min(65536);
                let mut chunk = vec![0u8; to_read];
                let mut read_n: u32 = 0;
                if unsafe {
                    WinHttpReadData(
                        req_h.0,
                        chunk.as_mut_ptr() as *mut c_void,
                        to_read as u32,
                        &mut read_n,
                    )
                } == 0
                {
                    anyhow::bail!(
                        "WinHttpReadData 读取 ESXi SOAP 响应体失败 (GetLastError={})",
                        unsafe { GetLastError() }
                    );
                }
                if read_n == 0 {
                    break;
                }
                resp_bytes.extend_from_slice(&chunk[..read_n as usize]);
                if resp_bytes.len() >= 2 * 1024 * 1024 {
                    break;
                }
            }

            let body = String::from_utf8(resp_bytes)
                .or_else(|e| Ok::<String, anyhow::Error>(String::from_utf8_lossy(e.as_bytes()).into_owned()))
                .context("解析 ESXi SOAP 响应编码失败")?;

            Ok(SoapHttpResp { status_code, body })
        }
    }
}

/// 通过 ESXi `:443` vSphere SOAP `/sdk` 远程开启或关闭 `TSM-SSH` 服务（解决裸装 ESXi 默认禁用 SSH 的鸡生蛋问题）
pub async fn bootstrap_esxi_ssh_via_soap(
    req: &EsxiSoapBootstrapReq,
) -> Result<EsxiSoapBootstrapRes> {
    let host = req.host.trim().to_string();
    if host.is_empty() {
        anyhow::bail!("ESXi 主机地址不能为空");
    }
    let port = if req.port == 0 { 443 } else { req.port };
    let username = if req.username.trim().is_empty() {
        "root".to_string()
    } else {
        req.username.trim().to_string()
    };
    let password = req.password.clone();
    let enable_ssh = req.enable_ssh;

    #[cfg(target_os = "windows")]
    {
        tokio::task::spawn_blocking(move || -> Result<EsxiSoapBootstrapRes> {
            let mut client = winhttp_soap::SoapHttpClient::new(&host, port)?;

            // 1. RetrieveServiceContent
            let sc_resp = client.post_soap(&build_retrieve_service_content_xml())?;
            if let Some(fault) = parse_soap_fault(&sc_resp.body) {
                return Ok(format_esxi_fault_result(&host, enable_ssh, &fault));
            }
            if sc_resp.status_code >= 400 {
                return Ok(EsxiSoapBootstrapRes {
                    ok: false,
                    ssh_running: false,
                    restricted_free_license: false,
                    message: format!(
                        "ESXi /sdk 端点返回 HTTP {}，请确认目标为 VMware ESXi 主机且 443 端口可访问",
                        sc_resp.status_code
                    ),
                });
            }
            let refs = parse_service_content_refs(&sc_resp.body);

            // 2. Login
            let login_resp =
                client.post_soap(&build_login_xml(&refs.session_manager, &username, &password))?;
            if let Some(fault) = parse_soap_fault(&login_resp.body) {
                return Ok(format_esxi_fault_result(&host, enable_ssh, &fault));
            }
            if login_resp.status_code >= 400 {
                return Ok(EsxiSoapBootstrapRes {
                    ok: false,
                    ssh_running: false,
                    restricted_free_license: false,
                    message: format!("ESXi Login 返回 HTTP {}", login_resp.status_code),
                });
            }

            // 3. 查询 HostSystem.configManager.serviceSystem（失败时回退标准 MoRef "serviceSystem"）
            let ss_resp = client
                .post_soap(&build_retrieve_service_system_xml(
                    &refs.property_collector,
                    "ha-host",
                ))
                .ok();
            let service_system = ss_resp
                .as_ref()
                .and_then(|r| parse_service_system_moref(&r.body))
                .unwrap_or_else(|| "serviceSystem".to_string());

            // 4. StartService("TSM-SSH") 或 StopService("TSM-SSH")
            let action_resp =
                client.post_soap(&build_service_action_xml(&service_system, "TSM-SSH", enable_ssh))?;

            // 5. Logout（尽力释放会话）
            let _ = client.post_soap(&build_logout_xml(&refs.session_manager));

            if let Some(fault) = parse_soap_fault(&action_resp.body) {
                return Ok(format_esxi_fault_result(&host, enable_ssh, &fault));
            }
            if action_resp.status_code >= 400 {
                return Ok(EsxiSoapBootstrapRes {
                    ok: false,
                    ssh_running: false,
                    restricted_free_license: false,
                    message: format!(
                        "调用 ESXi {}Service(TSM-SSH) 返回 HTTP {}",
                        if enable_ssh { "Start" } else { "Stop" },
                        action_resp.status_code
                    ),
                });
            }

            Ok(EsxiSoapBootstrapRes {
                ok: true,
                ssh_running: enable_ssh,
                restricted_free_license: false,
                message: if enable_ssh {
                    format!(
                        "已通过 ESXi vSphere SOAP ({}:{}) 成功启动 TSM-SSH 服务，现在可直接 SSH 登录！",
                        host, port
                    )
                } else {
                    format!(
                        "已通过 ESXi vSphere SOAP ({}:{}) 成功停止 TSM-SSH 服务。",
                        host, port
                    )
                },
            })
        })
        .await
        .map_err(|e| anyhow::anyhow!("执行 ESXi SOAP 线程异常: {}", e))?
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (port, username, password, enable_ssh);
        Ok(EsxiSoapBootstrapRes {
            ok: false,
            ssh_running: false,
            restricted_free_license: false,
            message: format!(
                "当前非 Windows 宿主机平台，原生 WinHTTP ESXi SOAP 客户端不可用；请手动访问 https://{}/ui 启用 TSM-SSH 服务。",
                host
            ),
        })
    }
}

// ==================== Windows WinRM Zero-SSH Bootstrapper & One-Liner Script ====================

/// 生成 Win10/11 / Windows Server 管理员 PowerShell 一键复制粘贴开启 OpenSSH Server 的单行脚本
/// 包含：自动安装 OpenSSH.Server、设置自启并启动 sshd、放行 TCP 22 防火墙、写入 LocalAccountTokenFilterPolicy=1
pub fn get_windows_enable_ssh_script() -> String {
    concat!(
        "$ErrorActionPreference='Stop'; ",
        "$cap=Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*'; ",
        "if($cap -and $cap.State -ne 'Installed'){ Add-WindowsCapability -Online -Name $cap.Name | Out-Null }; ",
        "Set-Service -Name sshd -StartupType Automatic; Start-Service sshd; ",
        "if(-not (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)){ ",
        "New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH SSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null }; ",
        "$reg='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'; ",
        "New-ItemProperty -Path $reg -Name 'LocalAccountTokenFilterPolicy' -Value 1 -PropertyType DWord -Force | Out-Null; ",
        "Write-Host 'OpenSSH Server (TCP 22) 已就绪，可返回初始化助手连接！' -ForegroundColor Green"
    )
    .to_string()
}

/// 利用本机 Windows PowerShell `Invoke-Command`（复用系统原生 SSPI/Kerberos/NTLMv2）通过 WinRM 为远端 Windows 启用 OpenSSH Server
pub async fn bootstrap_windows_ssh_via_winrm(
    req: &WinRmBootstrapReq,
) -> Result<WinRmBootstrapRes> {
    let manual_script = get_windows_enable_ssh_script();
    let host = req.host.trim().to_string();
    if host.is_empty() {
        anyhow::bail!("目标 Windows 主机地址不能为空");
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
    {
        anyhow::bail!("目标 Windows 主机地址包含非法字符");
    }
    let username = req.username.trim().to_string();
    if username.is_empty() {
        anyhow::bail!("WinRM 管理员用户名不能为空");
    }
    let port = if req.port == 0 {
        if req.use_https { 5986 } else { 5985 }
    } else {
        req.port
    };
    let use_https = req.use_https;
    let password = zeroize::Zeroizing::new(req.password.clone());

    #[cfg(target_os = "windows")]
    {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        use tokio::io::AsyncWriteExt;
        use zeroize::Zeroizing;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let runner_ps = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$u = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = $u
try { [Console]::OutputEncoding = $u; [Console]::InputEncoding = $u } catch {}
$rawB64 = ([Console]::In.ReadToEnd()).Trim()
$rawJson = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($rawB64))
$cfg = $rawJson | ConvertFrom-Json
$secPwd = ConvertTo-SecureString $cfg.password -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($cfg.username, $secPwd)
$so = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck -OpenTimeout 15000 -OperationTimeout 60000
$icArgs = @{
    ComputerName  = $cfg.host
    Port          = [int]$cfg.port
    Credential    = $cred
    SessionOption = $so
    ErrorAction   = 'Stop'
}
if ($cfg.use_https) { $icArgs['UseSSL'] = $true }
$res = Invoke-Command @icArgs -ScriptBlock {
    $ErrorActionPreference = 'Stop'
    $cap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*' | Select-Object -First 1
    if ($cap -and $cap.State -ne 'Installed') {
        Add-WindowsCapability -Online -Name $cap.Name | Out-Null
    }
    Set-Service -Name sshd -StartupType Automatic
    Start-Service sshd
    if (-not (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH SSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
    }
    $reg = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    New-ItemProperty -Path $reg -Name 'LocalAccountTokenFilterPolicy' -Value 1 -PropertyType DWord -Force | Out-Null
    $svc = Get-Service -Name sshd
    Write-Output ('SSHD_STATUS=' + $svc.Status)
}
$res | ForEach-Object { Write-Output $_ }
"#;
        let utf16_le: Vec<u8> = runner_ps
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let encoded = B64.encode(&utf16_le);

        let payload_json = Zeroizing::new(
            serde_json::json!({
                "host": host,
                "port": port,
                "use_https": use_https,
                "username": username,
                "password": password.as_str(),
            })
            .to_string(),
        );
        let payload_b64 = Zeroizing::new(B64.encode(payload_json.as_bytes()));

        let mut child = tokio::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-OutputFormat",
                "Text",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &encoded,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .kill_on_drop(true)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload_b64.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        drop(payload_b64);
        drop(payload_json);

        let output = match tokio::time::timeout(
            std::time::Duration::from_secs(90),
            child.wait_with_output(),
        )
        .await
        {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                return Ok(WinRmBootstrapRes {
                    ok: false,
                    ssh_ready: false,
                    message: format!("调用本机 PowerShell WinRM 客户端失败: {}", e),
                    manual_script,
                });
            }
            Err(_) => {
                return Ok(WinRmBootstrapRes {
                    ok: false,
                    ssh_ready: false,
                    message: format!(
                        "通过 WinRM 连接 {}:{} 超时（90 秒）。若目标为 Win10/11 桌面版未开 WinRM，请直接复制下方一键脚本到目标机管理员 PowerShell 运行。",
                        host, port
                    ),
                    manual_script,
                });
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

        if output.status.success() && stdout.contains("SSHD_STATUS=Running") {
            return Ok(WinRmBootstrapRes {
                ok: true,
                ssh_ready: true,
                message: format!(
                    "已通过 WinRM ({}:{}) 在目标 Windows 上安装并启动 OpenSSH Server (TCP 22)，现在可直接 SSH 登录！",
                    host, port
                ),
                manual_script,
            });
        }

        let err_detail = if !stderr.is_empty() { stderr } else { stdout };
        let lower = err_detail.to_ascii_lowercase();
        let hint = if lower.contains("trustedhosts") {
            format!(
                "WinRM TrustedHosts 未包含目标 IP。请在本机管理员 PowerShell 执行：\n\
Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value '{}' -Concatenate -Force\n\
或直接在目标机执行下方一键开启 SSH 脚本。\n原始报错：{}",
                host, err_detail
            )
        } else {
            format!(
                "WinRM 远程引导失败（目标可能未开启 WinRM 服务，Windows 10/11 桌面版默认关闭 WinRM）。请复制下方一键脚本在目标机管理员 PowerShell 中运行。\n原始报错：{}",
                err_detail
            )
        };

        Ok(WinRmBootstrapRes {
            ok: false,
            ssh_ready: false,
            message: hint,
            manual_script,
        })
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (port, use_https, password);
        Ok(WinRmBootstrapRes {
            ok: false,
            ssh_ready: false,
            message: "当前非 Windows 宿主机平台，不支持本机 SSPI WinRM 引导；请复制下方一键脚本至目标 Windows 管理员 PowerShell 执行。".to_string(),
            manual_script,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_esxi_soap_xml_builders_and_escaping() {
        let sc = build_retrieve_service_content_xml();
        assert!(sc.contains("vim25:RetrieveServiceContent"));
        assert!(sc.contains("ServiceInstance"));

        let login = build_login_xml("ha-sessionmgr", "root", "P@ss<&>\"'123");
        assert!(login.contains("<vim25:userName>root</vim25:userName>"));
        assert!(login.contains("P@ss&lt;&amp;&gt;&quot;&apos;123"));

        let start = build_service_action_xml("serviceSystem", "TSM-SSH", true);
        assert!(start.contains("<vim25:StartService>"));
        assert!(start.contains("<vim25:id>TSM-SSH</vim25:id>"));

        let stop = build_service_action_xml("serviceSystem", "TSM-SSH", false);
        assert!(stop.contains("<vim25:StopService>"));
        assert!(stop.contains("<vim25:id>TSM-SSH</vim25:id>"));

        let logout = build_logout_xml("ha-sessionmgr");
        assert!(logout.contains("vim25:Logout"));
    }

    #[test]
    fn test_esxi_soap_parse_service_content_and_service_system() {
        let resp = r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
<soapenv:Body>
<RetrieveServiceContentResponse xmlns="urn:vim25">
  <returnval>
    <rootFolder type="Folder">ha-folder-root</rootFolder>
    <propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector>
    <sessionManager type="SessionManager">ha-sessionmgr</sessionManager>
  </returnval>
</RetrieveServiceContentResponse>
</soapenv:Body>
</soapenv:Envelope>"#;
        let refs = parse_service_content_refs(resp);
        assert_eq!(refs.session_manager, "ha-sessionmgr");
        assert_eq!(refs.property_collector, "ha-property-collector");
        assert_eq!(refs.root_folder, "ha-folder-root");

        let prop_resp = r#"<RetrievePropertiesResponse xmlns="urn:vim25">
  <returnval>
    <obj type="HostSystem">ha-host</obj>
    <propSet>
      <name>configManager.serviceSystem</name>
      <val type="HostServiceSystem">serviceSystem</val>
    </propSet>
  </returnval>
</RetrievePropertiesResponse>"#;
        assert_eq!(
            parse_service_system_moref(prop_resp).as_deref(),
            Some("serviceSystem")
        );
    }

    #[test]
    fn test_esxi_soap_fault_restricted_version_and_invalid_login() {
        let free_fault_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <soapenv:Fault>
      <faultcode>ServerFaultCode</faultcode>
      <faultstring>Current license or ESXi version prohibits execution of the requested operation.</faultstring>
      <detail>
        <RestrictedVersionFault xmlns="urn:vim25" xsi:type="RestrictedVersion"/>
      </detail>
    </soapenv:Fault>
  </soapenv:Body>
</soapenv:Envelope>"#;
        let fault = parse_soap_fault(free_fault_xml).expect("should parse SOAP fault");
        assert!(fault.is_restricted_version);
        let res = format_esxi_fault_result("192.168.10.50", true, &fault);
        assert!(!res.ok);
        assert!(res.restricted_free_license);
        assert!(res.message.contains("https://192.168.10.50/ui"));

        let bad_login_xml = r#"<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>Cannot complete login due to an incorrect user name or password.</faultstring><detail><InvalidLoginFault/></detail></soapenv:Fault>"#;
        let lf = parse_soap_fault(bad_login_xml).unwrap();
        assert!(lf.is_invalid_login);
        let lres = format_esxi_fault_result("192.168.10.50", true, &lf);
        assert!(!lres.ok);
        assert!(!lres.restricted_free_license);
    }

    #[test]
    fn test_windows_enable_ssh_script_complete() {
        let s = get_windows_enable_ssh_script();
        assert!(s.contains("OpenSSH.Server"));
        assert!(s.contains("Start-Service sshd"));
        assert!(s.contains("LocalPort 22"));
        assert!(s.contains("LocalAccountTokenFilterPolicy"));
    }

    #[test]
    fn test_esxi_soap_multi_set_cookie_extraction_and_nul_strip() {
        let headers = vec![
            "JSESSIONID=deadbeef; Path=/; HttpOnly".to_string(),
            "vmware_soap_session=\"52f1a2b3-c4d5\"; Path=/; HttpOnly; Secure\0\0".to_string(),
            "BIGipServer=12345; Path=/".to_string(),
        ];
        assert_eq!(
            extract_vmware_soap_session_cookie(&headers).as_deref(),
            Some("vmware_soap_session=\"52f1a2b3-c4d5\"")
        );

        // 仅含无关 Cookie 时返回 None，避免覆写已有 vmware_soap_session
        let unrelated = vec![
            "LB_COOKIE=node1; Path=/".to_string(),
            "other=val\0".to_string(),
        ];
        assert!(extract_vmware_soap_session_cookie(&unrelated).is_none());
    }

    #[test]
    fn test_esxi_soap_fault_direction_sensitive_state_matching() {
        let not_running_xml = r#"<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>Service TSM-SSH is not running.</faultstring></soapenv:Fault>"#;
        let nr_fault = parse_soap_fault(not_running_xml).unwrap();
        assert!(!nr_fault.is_already_running);
        assert!(nr_fault.is_already_stopped);

        // 启动方向 (enable_ssh = true) 遇到 "not running" 绝不能误判为成功已启动！
        let start_res = format_esxi_fault_result("192.168.10.50", true, &nr_fault);
        assert!(!start_res.ok);
        assert!(!start_res.ssh_running);

        // 停止方向 (enable_ssh = false) 遇到 "not running" 才属于已在目标停止态
        let stop_res = format_esxi_fault_result("192.168.10.50", false, &nr_fault);
        assert!(stop_res.ok);
        assert!(!stop_res.ssh_running);

        let already_running_xml = r#"<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>Service TSM-SSH is already running.</faultstring></soapenv:Fault>"#;
        let ar_fault = parse_soap_fault(already_running_xml).unwrap();
        assert!(ar_fault.is_already_running);
        assert!(!ar_fault.is_already_stopped);

        let start_ar = format_esxi_fault_result("192.168.10.50", true, &ar_fault);
        assert!(start_ar.ok);
        assert!(start_ar.ssh_running);

        // 停止方向遇到 "already running" 不能误判为已停止
        let stop_ar = format_esxi_fault_result("192.168.10.50", false, &ar_fault);
        assert!(!stop_ar.ok);
        assert!(!stop_ar.ssh_running);
    }
}

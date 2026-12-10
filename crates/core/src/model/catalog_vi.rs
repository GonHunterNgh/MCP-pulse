use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerDescriptionVi {
    pub short_title: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerDescriptionEn {
    pub short_title: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerDescriptionBilingual {
    pub description_vi: ServerDescriptionVi,
    pub description_en: ServerDescriptionEn,
}

pub fn describe_server(name: &str, cmd: &str, args: &[String]) -> ServerDescriptionVi {
    describe_server_bilingual(name, cmd, args).description_vi
}

pub fn describe_server_en(name: &str, cmd: &str, args: &[String]) -> ServerDescriptionEn {
    describe_server_bilingual(name, cmd, args).description_en
}

pub fn describe_server_bilingual(
    name: &str,
    cmd: &str,
    args: &[String],
) -> ServerDescriptionBilingual {
    let norm = normalize_key(name);
    let combined = format!(
        "{norm} {} {}",
        cmd.to_ascii_lowercase(),
        args.join(" ").to_ascii_lowercase()
    );

    // Exact / priority match for common ecosystem MCP servers.
    if norm.contains("claude-mem") || combined.contains("claude-mem") {
        return dual(
            "Ghi nhớ dài hạn AI",
            "Lưu và tìm lại ngữ cảnh, bài học giữa các phiên làm việc AI",
            "AI Long-Term Memory",
            "Persists and retrieves context and lessons across AI coding sessions",
        );
    }
    if norm.contains("codegraph") || combined.contains("codegraph") {
        return dual(
            "Lập chỉ mục & đồ thị mã nguồn",
            "Phân tích cấu trúc hàm, lời gọi và phụ thuộc trong dự án",
            "Code Index & Call Graph",
            "Analyzes symbol structure, call paths, and dependencies in your codebase",
        );
    }
    if norm.contains("chrome-devtools") || combined.contains("chrome-devtools") {
        return dual(
            "Điều khiển trình duyệt Chrome",
            "Tự động hóa trình duyệt, đọc DOM, console và mạng qua DevTools",
            "Chrome Browser Automation",
            "Automates Chrome and inspects DOM, console logs, and network via DevTools",
        );
    }
    if norm.contains("context-monitor") || combined.contains("context-monitor") {
        return dual(
            "Theo dõi mức dùng ngữ cảnh",
            "Giám sát dung lượng context window của agent đang chạy",
            "Context Usage Monitor",
            "Tracks context window utilization for running AI agents",
        );
    }
    if norm.contains("context7") || combined.contains("context7") {
        return dual(
            "Tra cứu tài liệu thư viện",
            "Lấy tài liệu API và ví dụ mới nhất cho framework và thư viện",
            "Library Docs Lookup",
            "Fetches up-to-date API documentation and code examples for libraries",
        );
    }
    if norm.contains("node_repl") || norm.contains("node-repl") || combined.contains("node-repl") {
        return dual(
            "Môi trường chạy thử Node.js",
            "Chạy nhanh đoạn mã JavaScript/Node.js cục bộ để kiểm tra",
            "Node.js Local REPL",
            "Executes JavaScript/Node.js snippets locally for quick verification",
        );
    }
    if norm.contains("chatgpt") || combined.contains("chatgpt") {
        return dual(
            "Kết nối ChatGPT",
            "Trao đổi và đồng bộ ngữ cảnh làm việc với ChatGPT",
            "ChatGPT Bridge",
            "Exchanges and synchronizes working context with ChatGPT",
        );
    }

    // Heuristic bilingual fallback based on keywords in name/cmd/args.
    if contains_any(
        &combined,
        &[
            "sqlite", "postgres", "mysql", "mariadb", "sql", "duckdb", "db",
        ],
    ) {
        return dual(
            "Truy vấn cơ sở dữ liệu",
            "Kết nối và truy vấn dữ liệu từ cơ sở dữ liệu cho AI agent",
            "Database Query Tool",
            "Connects AI agents to inspect schemas and run database queries",
        );
    }
    if contains_any(&combined, &["github", "gitlab", "git"]) {
        return dual(
            "Thao tác Git & kho mã nguồn",
            "Đọc lịch sử commit, nhánh, PR hoặc issue trên kho mã nguồn",
            "Git & Repository Tools",
            "Reads commits, branches, pull requests, and issues across repositories",
        );
    }
    if contains_any(&combined, &["filesystem", "files", "fs-mcp", "mcp-fs"]) {
        return dual(
            "Đọc ghi tệp tin cục bộ",
            "Cung cấp quyền đọc/tìm kiếm tệp tin có kiểm soát cho AI",
            "Local Filesystem Access",
            "Provides scoped local file reading and search capabilities for AI",
        );
    }
    if contains_any(
        &combined,
        &["playwright", "puppeteer", "browser", "chromium", "chrome"],
    ) {
        return dual(
            "Tự động hóa trình duyệt",
            "Mở trang web, chụp ảnh và kiểm thử giao diện tự động",
            "Browser Automation",
            "Drives web pages, captures screenshots, and runs automated UI checks",
        );
    }
    if contains_any(&combined, &["figma", "design"]) {
        return dual(
            "Đọc thiết kế Figma",
            "Trích xuất bố cục, token và thành phần giao diện từ Figma",
            "Figma Design Reader",
            "Extracts layouts, design tokens, and UI components from Figma",
        );
    }
    if contains_any(&combined, &["firebase", "gcloud", "aws", "azure", "cloud"]) {
        return dual(
            "Thao tác dịch vụ đám mây",
            "Quản lý và kiểm tra tài nguyên hạ tầng đám mây",
            "Cloud Infrastructure Tools",
            "Manages and inspects cloud resources and deployments",
        );
    }
    if contains_any(&combined, &["docker", "kubernetes", "k8s", "container"]) {
        return dual(
            "Quản lý container & dịch vụ",
            "Kiểm tra trạng thái container và log vận hành",
            "Container & Service Tools",
            "Inspects container status, workloads, and runtime logs",
        );
    }
    if contains_any(
        &combined,
        &["search", "fetch", "tavily", "exa", "scrape", "web"],
    ) {
        return dual(
            "Tìm kiếm & lấy dữ liệu web",
            "Tra cứu thông tin trực tuyến và đọc nội dung trang web",
            "Web Search & Fetch",
            "Searches the web and retrieves page content for AI agents",
        );
    }

    let label_vi = if name.trim().is_empty() {
        "MCP không tên"
    } else {
        name.trim()
    };
    let label_en = if name.trim().is_empty() {
        "Unnamed MCP"
    } else {
        name.trim()
    };
    dual(
        &format!("Máy chủ MCP: {label_vi}"),
        "Công cụ mở rộng chức năng cho AI client",
        &format!("MCP Server: {label_en}"),
        "Extension tool server for AI clients",
    )
}

fn dual(
    short_title_vi: &str,
    summary_vi: &str,
    short_title_en: &str,
    summary_en: &str,
) -> ServerDescriptionBilingual {
    ServerDescriptionBilingual {
        description_vi: ServerDescriptionVi {
            short_title: short_title_vi.to_string(),
            summary: summary_vi.to_string(),
        },
        description_en: ServerDescriptionEn {
            short_title: short_title_en.to_string(),
            summary: summary_en.to_string(),
        },
    }
}

fn normalize_key(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

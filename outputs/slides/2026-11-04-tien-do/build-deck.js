/**
 * build-deck.js — Báo cáo tiến độ RQ-C1 (04/11/2026)
 *
 * Bản 3 — theo feedback người dùng:
 *   (1) nhiều chữ hơn hẳn: bullet là câu đầy đủ, có số liệu + giải thích;
 *   (2) phẳng, không màu mè: nền trắng, chữ #1A1A1A, phụ đề xám,
 *       MỘT màu nhấn #1F3864 (tiêu đề + header bảng). Không card màu, không chip,
 *       không stat callout, không chevron, không dot-grid, không nền khối màu.
 *
 * LƯU Ý KỸ THUẬT (đã gặp lỗi thật): pptxgenjs 4.0.1 ghi thêm một <a:pPr> thứ hai
 * khi một paragraph có nhiều run (inline bold) — pPr thứ hai đè bullet/indent và
 * làm OOXML sai. Vì vậy mỗi paragraph ở đây dùng ĐÚNG MỘT run; nhấn mạnh bằng
 * paragraph in đậm riêng, không bằng run lồng.
 *
 * Chạy: node build-deck.js
 * Nguồn số liệu: xem traceability-map.md
 */

const pptxgen = require("pptxgenjs");
const path = require("path");

const OUT = path.join(__dirname, "2026-11-04-tien-do.pptx");

const INK = "1A1A1A";
const MUTED = "595959";
const ACCENT = "1F3864";
const LINE = "BFBFBF";
const WHITE = "FFFFFF";

const F_HEAD = "Cambria";
const F_BODY = "Calibri";

const MX = 0.9;
const CW = 11.53;

const pptx = new pptxgen();
pptx.layout = "LAYOUT_WIDE"; // 13.333 x 7.5
pptx.author = "RQ-C1";
pptx.company = "Đồ án tốt nghiệp";
pptx.title = "Đánh giá CVE cho web-facing target (RQ-C1) — báo cáo tiến độ 2026-11-04";
pptx.subject = "Báo cáo tiến độ RQ-C1";
pptx.theme = { headFontFace: F_HEAD, bodyFontFace: F_BODY };

/* ------------------------------------------------------------------ helpers */

function title(s, text, size) {
  s.addText(text, {
    x: MX, y: 0.42, w: 9.55, h: 0.8,
    fontFace: F_HEAD, fontSize: size || 25, bold: true, color: ACCENT,
    margin: 0, valign: "top", lineSpacingMultiple: 1.05,
  });
}

function status(s, text) {
  if (!text) return;
  s.addText(text, {
    x: 9.85, y: 0.52, w: 2.58, h: 0.3,
    fontFace: F_BODY, fontSize: 8.5, bold: true, color: MUTED,
    align: "right", charSpacing: 1, margin: 0, valign: "middle",
  });
}

function footer(s, n) {
  s.addText("RQ-C1  ·  Báo cáo tiến độ  ·  2026-11-04", {
    x: MX, y: 7.06, w: 7.2, h: 0.24,
    fontFace: F_BODY, fontSize: 8.5, color: MUTED, margin: 0, valign: "middle",
  });
  s.addText(String(n), {
    x: 11.4, y: 7.02, w: 1.03, h: 0.28,
    fontFace: F_BODY, fontSize: 9, color: MUTED, align: "right", margin: 0, valign: "middle",
  });
}

/** hộp viền mảnh, nền trắng, không màu */
function box(s, x, y, w, h, dashed) {
  s.addShape(pptx.ShapeType.rect, {
    x, y, w, h,
    fill: { color: WHITE },
    line: { color: LINE, width: 0.9, dashType: dashed ? "dash" : "solid" },
  });
}

/** MỘT paragraph = MỘT run (xem ghi chú đầu file). */
function P(text, o) {
  const opt = o || {};
  return {
    text,
    options: {
      fontSize: opt.size || 12.5,
      color: opt.color || INK,
      bold: !!opt.bold,
      italic: !!opt.italic,
      bullet: (opt.bullet === undefined ? true : opt.bullet) ? { indent: 13 } : false,
      indentLevel: opt.level || 0,
      paraSpaceAfter: opt.after === undefined ? 7 : opt.after,
      breakLine: true,
    },
  };
}

function body(s, x, y, w, h, paras, size, color) {
  s.addText(paras, {
    x, y, w, h,
    fontFace: F_BODY, fontSize: size || 12.5, color: color || INK,
    margin: 0, valign: "top", lineSpacingMultiple: 1.12,
  });
}

/* ============================================================ 1. TITLE */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };

  s.addText("Đánh giá CVE cho web-facing target (RQ-C1)", {
    x: MX, y: 1.05, w: 11.4, h: 0.85,
    fontFace: F_HEAD, fontSize: 30, bold: true, color: ACCENT,
    margin: 0, valign: "top",
  });

  s.addText("Báo cáo tiến độ  ·  2026-11-04", {
    x: MX, y: 1.98, w: 11.4, h: 0.34,
    fontFace: F_BODY, fontSize: 15, color: INK, margin: 0, valign: "middle",
  });

  s.addText("Kết luận lỗ hổng CVE có thực sự áp dụng vào một hệ thống web cụ thể (mức Applicable) hay không.", {
    x: MX, y: 2.4, w: 10.6, h: 0.6,
    fontFace: F_BODY, fontSize: 13, color: MUTED, margin: 0, valign: "top", lineSpacingMultiple: 1.15,
  });

  s.addText("Nội dung báo cáo", {
    x: MX, y: 3.28, w: 6.0, h: 0.28,
    fontFace: F_BODY, fontSize: 11.5, bold: true, color: ACCENT, margin: 0, valign: "middle",
  });

  const agenda = [
    "1.  Bài toán và phạm vi quan sát (slide 2)",
    "2.  Bối cảnh công cụ: Nuclei và ba nhánh matcher (slide 3)",
    "3.  Khung kết luận 2 mức — D-072 (slide 4)",
    "4.  Sandbox ground truth và sáu phương pháp cơ sở (slide 5)",
    "5.  Kết quả benchmark N = 65 và cách đọc bảng (slide 6)",
    "6.  Trạng thái Fusion v2, kết quả trung thực, đóng góp (slide 7–9)",
    "7.  Bước tiếp theo (slide 10)",
  ];
  body(s, MX, 3.6, 9.6, 2.2, agenda.map((t) => ({
    text: t,
    options: { fontSize: 12, color: INK, bullet: false, breakLine: true, paraSpaceAfter: 4 },
  })));

  s.addText("Toàn bộ số liệu trong báo cáo truy vết được tới file nguồn trong workspace — xem traceability-map.md đi kèm.", {
    x: MX, y: 6.25, w: 11.3, h: 0.3,
    fontFace: F_BODY, fontSize: 10, color: MUTED, margin: 0, valign: "middle",
  });

  footer(s, 1);

  s.addNotes(
    "Chào thầy/cô. Đây là báo cáo tiến độ đề tài RQ-C1 — đánh giá CVE cho một hệ thống web nhìn từ bên ngoài. " +
    "Câu hỏi của đề tài không phải 'máy chủ chạy bản nào' mà là 'lỗ hổng đã công bố có thực sự áp dụng vào hệ thống này hay không'. " +
    "Báo cáo đi theo bảy mục ghi trên slide: bài toán, bối cảnh công cụ, khung kết luận 2 mức vừa chốt ngày 04/11, sandbox ground truth, kết quả benchmark N = 65, trạng thái và kết quả của Fusion v2, cuối cùng là bước tiếp theo. " +
    "Mọi số liệu đều có file nguồn, liệt kê trong traceability-map.md."
  );
}

/* ============================================================ 2. BÀI TOÁN */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Bài toán: CVE có thực sự ảnh hưởng hệ thống này?");

  body(s, MX, 1.45, CW, 0.62, [
    P("Đề tài chỉ quan sát mục tiêu qua HTTP từ bên ngoài: không SSH, không đọc danh sách package, không dùng metadata container. SSH và cấu hình lab chỉ được dùng làm ground truth để chấm điểm, không phải đầu vào của phương pháp.", { bullet: false, color: MUTED, after: 0 }),
  ]);

  body(s, MX, 2.2, CW, 2.35, [
    P("(a) Câu hỏi trung tâm. Với một hệ thống web chỉ nhìn được từ ngoài, làm sao biết một CVE đã công bố có thực sự ảnh hưởng — chứ không chỉ là “có khả năng” trên lý thuyết?", { after: 9 }),
    P("(b) So version là chưa đủ, vì ba lý do. Thứ nhất, version có thể bị ẩn: header tắt, WAF, hoặc CMS không lộ phiên bản. Thứ hai, bản phân phối có thể đã được vá ngầm (backport) nên số version vẫn “cũ” trong khi lỗ hổng đã được xử lý. Thứ ba, nhiều lỗ hổng chỉ hiện diện khi một cấu hình cụ thể đang bật — một tính năng, một plugin, một quyền nhất định.", { after: 0 }),
  ]);

  box(s, MX, 4.3, CW, 1.05);
  body(s, MX + 0.24, 4.42, CW - 0.48, 0.85, [
    P("Ví dụ", { bullet: false, bold: true, color: ACCENT, after: 4, size: 11.5 }),
    P("Thấy “WordPress 5.8” và biết có CVE công bố ảnh hưởng 5.8 — vẫn chưa thể kết luận “dính”. Cần biết bản thật đang chạy (5.8, 5.8.1, hay bản đã backport) và điều kiện cấu hình của ca đó. Trong lab, cùng plugin 9.1.1.1: bật 2FA thì khai thác được (Applicable), tắt 2FA thì không (Not Applicable).", { bullet: false, after: 0, size: 11.5 }),
  ]);

  body(s, MX, 5.6, CW, 0.7, [
    P("(c) Vì vậy mục tiêu của đề tài là mức “Applicable” — lỗ hổng thực sự hiện diện trên deployment — thay vì dừng ở “affected version” như các cách so version thông thường.", { after: 8 }),
    P("Ngoài phạm vi: kiểm kê package Ubuntu, quét OpenSSH, và khai thác làm phương pháp chính. SSH cùng cấu hình lab chỉ dùng để tạo nhãn chuẩn.", { color: MUTED, size: 11, after: 0 }),
  ]);

  footer(s, 2);

  s.addNotes(
    "Bài toán đặt ra rất cụ thể: chỉ có HTTP, vậy làm sao kết luận được một CVE có thật sự ảnh hưởng. " +
    "So version là chưa đủ vì ba lý do — version bị ẩn, bị vá ngầm, hoặc lỗ hổng phụ thuộc cấu hình. " +
    "Ví dụ trong lab làm rõ điều này: cùng plugin 9.1.1.1, bật 2FA thì khai thác được, tắt 2FA thì không. " +
    "Nên mục tiêu là mức Applicable, không dừng ở affected. " +
    "Nguồn: context/PROJECT.md §2, §4; context/CURRENT_STATE.md §23; experiments/pilot-3cve/."
  );
}

/* ============================================================ 3. NUCLEI */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Bối cảnh: Nuclei — không chỉ “so version”");

  body(s, MX, 1.42, CW, 0.75, [
    P("(a) Nuclei là scanner dựa trên template. Mỗi CVE có một template mô tả request cần gửi và dấu hiệu cần khớp trong response. Template được cập nhật nhanh sau khi CVE công bố, và công cụ có hỗ trợ AI khi viết template — đây là công bố của nhà phát triển, đề tài không đo hạng mục này.", { after: 0 }),
  ]);

  body(s, MX, 2.22, CW, 0.4, [
    P("(b) Nuclei không chỉ so version. Template có ba nhánh matcher, tương ứng ba mức bằng chứng khác nhau:", { bullet: false, after: 0 }),
  ]);

  const mrows = [
    ["Nhánh matcher", "Bằng chứng thu được", "Giới hạn"],
    ["version", "Đọc chuỗi phiên bản trong response rồi so với dải affected.", "Chỉ lặp lại kết luận mức 1; im lặng khi version bị ẩn."],
    ["feature", "Route hoặc tính năng có tồn tại: endpoint trả 200, file cấu hình đọc được, form xuất hiện.", "Chứng minh thành phần có mặt, không chứng minh tác động."],
    ["impact", "Payload tối thiểu cộng hiệu ứng: file đọc vượt quyền, marker được ghi, thời gian phản hồi đổi.", "Cần quyền gửi payload; im lặng vẫn không phải bằng chứng an toàn."],
  ];
  const mtrs = mrows.map((r, i) => r.map((c, j) => ({
    text: c,
    options: i === 0
      ? { bold: true, color: WHITE, fill: { color: ACCENT }, fontSize: 10, align: "left" }
      : { color: INK, fontSize: 10, bold: j === 0, align: "left" },
  })));
  s.addTable(mtrs, {
    x: MX, y: 2.6,
    colW: [1.7, 5.15, 4.65],
    rowH: 0.46,
    border: { type: "solid", color: LINE, pt: 0.75 },
    fontFace: F_BODY, fontSize: 10, color: INK,
    valign: "middle", margin: 0.06, autoPage: false,
  });

  body(s, MX, 4.68, CW, 0.85, [
    P("(c) Nhóm “chỉ so version” là tầng cơ bản. CPE, advisory và patch range cho biết ứng viên nào đáng xem, nhưng không đủ để kết luận. Trong benchmark của đề tài, nuclei đóng vai baseline “xác nhận có payload”: 19 template phủ 19/32 CVE, trong đó 12 template là khai thác và 7 template là detection/read-only.", { after: 0 }),
  ]);

  box(s, MX, 5.6, CW, 0.78);
  body(s, MX + 0.24, 5.7, CW - 0.48, 0.75, [
    P("Hệ quả khi so sánh. Cùng một công cụ có thể cho bằng chứng ở các mức khác nhau, nên phải nói rõ template đang ở nhánh nào. Không được gán “Nuclei = khai thác” hay “Nuclei = so version” cho toàn bộ công cụ.", { bullet: false, after: 0, size: 11.5 }),
  ]);

  footer(s, 3);

  s.addNotes(
    "Vì sao chọn Nuclei làm mốc so sánh: nó là scanner theo template, mỗi CVE một template, cập nhật nhanh, và có hỗ trợ AI khi viết template. " +
    "Nhưng điểm quan trọng là template không chỉ so version — có ba nhánh matcher: version, feature và impact, tương ứng ba mức bằng chứng. " +
    "Nhóm chỉ so version (CPE, advisory, patch) là tầng cơ bản, cần nhưng chưa đủ. " +
    "Lưu ý trung thực: hạng mục AI sinh template là công bố của ProjectDiscovery, đề tài không đo. " +
    "Nguồn: reviews/Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md §1–§2; experiments/methods/NOTE-nuclei-coverage-2026-10-27.md."
  );
}

/* ============================================================ 4. KHUNG 2 MỨC */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Khung kết luận 2 mức (D-072, chốt 04/11/2026)");
  status(s, "CONFIRMED — D-072");

  const bw = 5.62, by = 1.45, bh = 2.15;
  box(s, MX, by, bw, bh);
  body(s, MX + 0.24, by + 0.14, bw - 0.48, bh - 0.28, [
    P("Mức 1 — Affected (version)", { bullet: false, bold: true, color: ACCENT, size: 13.5, after: 6 }),
    P("Version của bản triển khai nằm trong dải affected của CVE. Kết luận này chỉ dựa trên so khớp version — CPE, advisory hoặc patch range — nên chưa nói gì về cấu hình hay khả năng thực tế của hệ thống.", { bullet: false, size: 11.5, after: 6 }),
    P("Đây là mức mà ba phương pháp cpe_only, advisory_only và patch_only đang dừng lại.", { bullet: false, size: 11.5, color: MUTED, after: 0 }),
  ]);

  box(s, MX + bw + 0.29, by, bw, bh);
  body(s, MX + bw + 0.29 + 0.24, by + 0.14, bw - 0.48, bh - 0.28, [
    P("Mức 2 — Applicable (hiện diện thật)", { bullet: false, bold: true, color: ACCENT, size: 13.5, after: 6 }),
    P("Lỗ hổng thực sự hiện diện trên deployment này. Đây là một kết luận duy nhất, đạt được bằng hai con đường chứng cứ:", { bullet: false, size: 11.5, after: 4 }),
    P("Đường 1 — đọc state/config: lỗi cấu hình (thiếu auth, misconfig, tính năng bật/tắt, file hoặc endpoint lộ). Không cần gửi payload.", { size: 11, after: 3 }),
    P("Đường 2 — gửi payload tối thiểu: lỗi injection (XSS, SSTI, SQLi), nơi “applicable” chỉ xác nhận được bằng dữ liệu thử và quan sát hiệu ứng.", { size: 11, after: 0 }),
  ]);

  body(s, MX, 3.8, CW, 2.7, [
    P("Đầu ra vẫn ba giá trị: Applicable / Not Applicable / Unknown. Unknown là bỏ phiếu trắng — chưa đủ chứng cứ để chốt — và tuyệt đối không được đọc thành “an toàn”.", { after: 8 }),
    P("Trục inferred vs confirmed là thuộc tính của cách làm (có gửi payload hay không), quyết định ranh giới an toàn và độ tin của kết luận — không phải một mức kết luận. Vì vậy “mức 3 — successfully exploitable” của khung cũ được gộp vào mức 2 dưới dạng “Applicable, xác nhận bằng payload”.", { after: 8 }),
    P("Hệ quả cho so sánh. Mọi phương pháp đều nhắm mức 2 nhưng bằng con đường khác nhau: nhóm version-only dễ nhầm affected thành applicable (sinh dương tính giả); fusion không gửi payload nên chỉ chốt được lớp cấu hình và trả Unknown cho lớp injection; nuclei nhánh impact xác nhận được lớp injection nhờ payload.", { after: 0 }),
  ]);

  footer(s, 4);

  s.addNotes(
    "Đây là thay đổi khái niệm chính của đợt này, chốt ngày 04/11 sau khi trao đổi với thầy/cô. " +
    "Khung cũ có ba mức: affected, applicable, successfully exploitable. Vấn đề là 'exploitable' không phải một kết luận khác — nó là 'applicable nhưng xác nhận bằng payload'. " +
    "Nay còn hai mức. Mức 1 chỉ so version. Mức 2 là lỗ hổng thực sự hiện diện, đạt bằng hai con đường: đọc state/config với lỗi cấu hình, hoặc gửi payload tối thiểu với lỗi injection. " +
    "Đầu ra vẫn ba giá trị; Unknown là bỏ phiếu trắng, không phải an toàn. Trục inferred/confirmed là thuộc tính của cách làm. " +
    "Nguồn: context/DECISIONS.md D-072 (ACCEPTED); notes/ket-luan-2-muc-2026-11-04.md; context/PROJECT.md §7."
  );
}

/* ============================================================ 5. ĐÃ LÀM */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Đã làm: sandbox ground truth 32 CVE / 70 case");
  status(s, "CONFIRMED · IN PROGRESS");

  body(s, MX, 1.42, CW, 0.95, [
    P("(a) Sandbox tái hiện. 32 CVE ID và 70 case, trải trên WordPress (core và plugin), Drupal, Roundcube, Joomla, Apache, nginx. Mỗi CVE có cặp đối chứng — bản dính lỗi và bản đã vá; một số ca có thêm biến thể cấu hình bật/tắt để tách biến “version” khỏi biến “cấu hình”.", { after: 0 }),
  ]);

  s.addText("(b) Sáu phương pháp cơ sở", {
    x: MX, y: 2.4, w: 6.0, h: 0.28,
    fontFace: F_BODY, fontSize: 12, bold: true, color: INK, margin: 0, valign: "middle",
  });

  const rows = [
    ["Phương pháp", "Nhóm", "Cách hoạt động"],
    ["cpe_only", "level 1", "So version quan sát được với dải version trong CPE của NVD."],
    ["advisory_only", "level 1", "So version với dải nêu trong advisory (gồm cả bản ghi NVD)."],
    ["patch_only", "level 1", "Dựng dải affected từ commit/release vá lỗi — làm offline, không đụng mục tiêu."],
    ["advisory_observed", "level 2", "Advisory cộng bằng chứng quan sát được từ mục tiêu, theo luật điều kiện tiên quyết."],
    ["fusion (v1)", "level 2", "Hợp nhất CPE, advisory, patch và bằng chứng quan sát, có xử lý xung đột."],
    ["nuclei_only", "scanner", "Chạy template nuclei trên mục tiêu; matched → Applicable, còn lại Unknown (V12)."],
  ];
  const trs = rows.map((r, i) => r.map((c, j) => ({
    text: c,
    options: i === 0
      ? { bold: true, color: WHITE, fill: { color: ACCENT }, fontSize: 10.5, align: "left" }
      : { color: INK, fontSize: 10.5, bold: j === 0, align: "left" },
  })));

  s.addTable(trs, {
    x: MX, y: 2.7,
    colW: [2.05, 1.05, 8.43],
    rowH: 0.35,
    border: { type: "solid", color: LINE, pt: 0.75 },
    fontFace: F_BODY, fontSize: 10.5, color: INK,
    valign: "middle", margin: 0.06, autoPage: false,
  });

  body(s, MX, 5.25, CW, 1.6, [
    P("(c) Phương pháp đề xuất — Fusion v2. Một hệ LLM đa agent gồm coordinator điều phối và bốn worker (recon, nuclei, specialist, verifier): các agent tự thu thập bằng chứng rồi suy luận, thay vì chỉ áp một luật cố định như fusion v1.", { after: 6 }),
    P("Nhãn chuẩn lấy từ reproduce thật trong lab loopback, không lấy từ công bố. Còn 1 CVE (CVE-2019-6341) chưa chốt nên nằm ngoài mẫu số; 4 case cấu hình mô phỏng bị loại theo D-068.", { color: MUTED, size: 10.5, after: 0 }),
  ]);

  footer(s, 5);

  s.addNotes(
    "Phần đã làm: dựng sandbox và tạo nhãn chuẩn. 32 CVE ID, 70 case — vì một CVE có nhiều trạng thái triển khai: bản dính, bản đã vá, cấu hình bật và tắt. " +
    "Sáu sản phẩm: WordPress core và plugin, Drupal, Roundcube, Joomla, Apache, nginx. " +
    "Sáu phương pháp cơ sở chia ba nhóm: ba phương pháp level 1 chỉ so version, hai phương pháp level 2 có dùng bằng chứng quan sát, và một scanner thật là nuclei. " +
    "Phương pháp đề xuất là Fusion v2 — LLM đa agent, tự thu thập bằng chứng và suy luận. " +
    "Lưu ý: nhãn lấy từ reproduce trong lab, còn 1 CVE chưa chốt và 4 case mô phỏng bị loại theo D-068. " +
    "Nguồn: experiments/methods/data/cases.json; context/CURRENT_STATE.md §53–§56, §144; D-046, D-068."
  );
}

/* ============================================================ 6. BENCHMARK */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Kết quả benchmark N = 65 — 7 phương pháp");
  status(s, "CONFIRMED");

  const rows = [
    ["Phương pháp", "TP", "FP", "TN", "Recall", "F1"],
    ["cpe_only", "14", "3", "12", ".467", ".596"],
    ["advisory_only", "13", "2", "12", ".433", ".578"],
    ["patch_only", "14", "2", "12", ".467", ".609"],
    ["advisory_observed", "8", "0", "13", ".267", ".421"],
    ["fusion (v1)", "8", "0", "14", ".267", ".421"],
    ["nuclei_only (V12)", "11", "0", "0", ".367", ".537"],
    ["fusion_v2 (LLM)", "3", "0", "12", ".100", ".182"],
  ];
  const trs = rows.map((r, i) => r.map((c, j) => ({
    text: c,
    options: i === 0
      ? { bold: true, color: WHITE, fill: { color: ACCENT }, fontSize: 10.5, align: j === 0 ? "left" : "center" }
      : { color: INK, fontSize: 11, bold: j === 0 || j === 4, align: j === 0 ? "left" : "center" },
  })));

  s.addTable(trs, {
    x: MX, y: 1.45,
    colW: [2.5, 0.64, 0.64, 0.64, 0.95, 0.78],
    rowH: 0.37,
    border: { type: "solid", color: LINE, pt: 0.75 },
    fontFace: F_BODY, fontSize: 11, color: INK,
    valign: "middle", margin: 0.06, autoPage: false,
  });

  s.addText("N = 65 = 70 case − 4 case cấu hình mô phỏng bị loại (D-068) − 1 case Unresolved (CVE-2019-6341).", {
    x: MX, y: 4.48, w: 6.3, h: 0.26,
    fontFace: F_BODY, fontSize: 9, color: MUTED, margin: 0, valign: "middle",
  });

  const cats = ["fusion_v2 (LLM)", "nuclei_only (V12)", "fusion (v1)", "advisory_observed", "patch_only", "advisory_only", "cpe_only"];
  const vals = [0.1, 0.367, 0.267, 0.267, 0.467, 0.433, 0.467];
  const cols = [ACCENT, ACCENT, "C8C8C8", "C8C8C8", "C8C8C8", "C8C8C8", "C8C8C8"];

  s.addChart(
    pptx.ChartType.bar,
    [{ name: "Recall", labels: cats, values: vals }],
    {
      x: 7.25, y: 1.35, w: 5.15, h: 3.1,
      barDir: "bar",
      chartColors: cols,
      showValue: true,
      dataLabelPosition: "outEnd",
      dataLabelFormatCode: "0.000",
      dataLabelFontSize: 8.5,
      dataLabelColor: "404040",
      dataLabelFontFace: F_BODY,
      catAxisLabelColor: INK,
      catAxisLabelFontSize: 9,
      catAxisLabelFontFace: F_BODY,
      valAxisLabelColor: "808080",
      valAxisLabelFontSize: 8.5,
      valAxisMaxVal: 0.56,
      valAxisMinVal: 0,
      valAxisMajorUnit: 0.1,
      valGridLine: { color: "E6E6E6", size: 0.75 },
      catGridLine: { style: "none" },
      showLegend: false,
      showTitle: false,
      border: { pt: 0, color: WHITE },
      barGapWidthPct: 40,
    }
  );

  s.addText("Recall theo từng phương pháp; hai cột màu đậm là nuclei và fusion_v2 — cặp đang được so sánh trực tiếp.", {
    x: 7.25, y: 4.48, w: 5.15, h: 0.26,
    fontFace: F_BODY, fontSize: 9, color: MUTED, margin: 0, valign: "middle",
  });

  s.addText("Cách đọc bảng", {
    x: MX, y: 4.85, w: 6.0, h: 0.28,
    fontFace: F_BODY, fontSize: 11.5, bold: true, color: ACCENT, margin: 0, valign: "middle",
  });

  body(s, MX, 5.17, 5.55, 1.45, [
    P("Recall = độ phủ. Trong số ca thật sự dính, phương pháp tìm ra được bao nhiêu. Ca Unknown vẫn nằm trong mẫu số — bỏ phiếu trắng không được tính là đúng.", { size: 10, after: 4 }),
    P("FP = dương tính giả. Số lần kết luận “dính” trong khi ground truth là không. Với nhóm chỉ so version, FP xuất hiện khi cấu hình đã tắt hoặc bản đã được vá ngầm.", { size: 10, after: 0 }),
  ], 10);

  body(s, 6.85, 5.17, 5.55, 1.45, [
    P("Unknown = bỏ phiếu trắng. Precision 1.0 chỉ có nghĩa “không sai khi đã dám kết luận”, không có nghĩa “bao phủ tốt”.", { size: 10, after: 4 }),
    P("nuclei có TN = 0 vì nuclei không bao giờ kết luận Not Applicable: không match thì trả Unknown. Im lặng của scanner không phải bằng chứng an toàn.", { size: 10, after: 0 }),
  ], 10);

  footer(s, 6);

  s.addNotes(
    "Đây là slide trọng tâm. Bảng đọc theo hai nhóm. " +
    "Nhóm version-only ở trên — cpe, advisory, patch — recall cao nhất, .43 đến .47, nhưng có 2–3 dương tính giả: chúng kết luận 'dính' khi cấu hình đã tắt hoặc bản đã được vá ngầm. " +
    "Nhóm level 2 — advisory_observed và fusion v1 — không có dương tính giả, precision 1.0, nhưng recall chỉ .267. " +
    "nuclei V12: 11 TP, 0 FP, recall .367, nhưng TN = 0 vì nuclei không có đường kết luận Not Applicable. " +
    "fusion_v2 hiện tại: 3 TP, recall .10 — thấp nhất bảng; slide 7 và 8 giải thích vì sao. " +
    "Nguồn: experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json; experiments/fusion-v2/results/benchmark-campaign-2026-11-03/scoring-final.json."
  );
}

/* ============================================================ 7. FUSION V2 STATUS */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Fusion v2: khung đã dựng, tool chưa cắm");
  status(s, "IN PROGRESS");

  body(s, MX, 1.4, CW, 0.5, [
    P("(a) Thiết kế: một coordinator điều phối và bốn worker. Coordinator chọn bước kiểm tra tiếp theo dựa trên trạng thái kết luận hiện tại.", { after: 0 }),
  ]);

  const workers = [
    ["recon", "Gửi request HTTP read-only, thu bằng chứng.", false],
    ["nuclei", "Chạy template trên mục tiêu. Chưa cắm.", true],
    ["specialist (WPScan)", "Tra cứu chuyên biệt cho WordPress. Chưa cắm.", true],
    ["verifier", "Chấp nhận hoặc từ chối từng claim từ bằng chứng.", false],
  ];
  workers.forEach((w, i) => {
    const x = MX + i * 2.9;
    box(s, x, 1.9, 2.65, 1.12, w[2]);
    s.addText(w[0], {
      x: x + 0.15, y: 1.98, w: 2.35, h: 0.3,
      fontFace: F_BODY, fontSize: 11.5, bold: true, color: w[2] ? MUTED : INK, margin: 0, valign: "middle",
    });
    s.addText(w[1], {
      x: x + 0.15, y: 2.3, w: 2.35, h: 0.65,
      fontFace: F_BODY, fontSize: 9.5, color: w[2] ? MUTED : INK, margin: 0, valign: "top", lineSpacingMultiple: 1.1,
    });
  });

  body(s, MX, 3.22, CW, 3.5, [
    P("(b) Đã chạy thật trong benchmark 03/11: coordinator, recon (đọc HTTP, không gửi payload) và verifier. Đây là ba vai có implementation đầy đủ.", { after: 8 }),
    P("(c) Chưa cắm tool: nuclei và specialist (WPScan) mới là interface rỗng — vai trò được khai báo trong thiết kế nhưng chưa có phần thực thi. Hai hộp nét đứt ở trên là hai vai này. Trong code, chúng tồn tại dưới dạng khai báo interface và không được coordinator gọi trong benchmark.", { after: 8 }),
    P("(d) Vì sao: 12/19 template nuclei của benchmark là template khai thác, bị giữ ngoài vì ranh giới “không tấn công”; 7 template detection/read-only đáng lẽ phải nối thì chưa nối — đây là lỗi tiến độ, không phải quyết định phương pháp; WPScan sau khảo sát gần như trùng việc recon nên chưa cắm.", { after: 8 }),
    P("(e) Hệ quả: benchmark hiện đo một bản “khuyết” so với thiết kế “nhiều tool + AI”. Con số 0.10 phải được đọc trong điều kiện đó, không phải như năng lực của phương pháp.", { after: 0 }),
  ]);

  footer(s, 7);

  s.addNotes(
    "Slide này để tránh hiểu sai con số 0.10. " +
    "Thiết kế là một coordinator cộng bốn worker. Nhưng chỉ ba vai chạy thật: coordinator, recon đọc HTTP, và verifier chấp nhận hay từ chối bằng chứng. " +
    "nuclei và specialist mới là interface rỗng. Lý do: 12 trong 19 template nuclei là khai thác nên bị giữ ngoài vì ranh giới không tấn công; 7 template detection đáng lẽ phải nối thì chưa nối — đây là lỗi tiến độ; WPScan khảo sát thấy gần như trùng recon. " +
    "Nghĩa là benchmark vừa rồi đo một hệ thiếu đúng phần 'nhiều tool' trong thiết kế 'nhiều tool + AI'. " +
    "Nguồn: context/DECISIONS.md D-072 (ý 2); context/CURRENT_STATE.md §138, §144; methodology/fusion-v2-wpscan-survey-2026-11-01.md."
  );
}

/* ============================================================ 8. KẾT QUẢ TRUNG THỰC */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Đọc kết quả một cách trung thực");
  status(s, "CONFIRMED · IN PROGRESS");

  body(s, MX, 1.42, CW, 4.2, [
    P("(a) Fusion v2 chưa thắng nuclei. Recall 0.10 (3 TP trên 30 ca Applicable) so với 0.37 (11 TP) của nuclei. Precision của fusion là 1.0 nhưng coverage chỉ 0.23 — nghĩa là phần lớn ca vẫn là Unknown.", { after: 8 }),
    P("(b) Lý do thứ nhất — bản chất lớp lỗ hổng. Corpus có nhiều CVE injection (XSS, SQLi, RCE). Với lớp này, “Applicable” chỉ xác nhận được bằng payload; fusion không gửi payload nên câu trả lời đúng là Unknown. Đây là hệ quả của khung 2 mức, không phải lỗi implementation.", { after: 8 }),
    P("(c) Lý do thứ hai — ba lỗi kỹ thuật trong khâu thu thập bằng chứng. Tìm được nhờ attribution 21 entry của 7 case lệch giữa fusion v2 và fusion v1:", { after: 4 }),
    P("excerpt cắt mất tín hiệu (12 lần): chuỗi version hoặc marker có trong response gốc nhưng bị mất khi trích đoạn đưa cho LLM đọc.", { level: 1, size: 11.3, after: 3 }),
    P("transport đọc nhầm response 0-byte (6 lần): body rỗng chính là dấu hiệu thành công của probe, nhưng bị coi là lỗi đọc (IncompleteRead).", { level: 1, size: 11.3, after: 3 }),
    P("redirect bị chặn (3 lần): 3xx kèm Location bị hiểu là đường dẫn không được phép, thay vì được ghi nhận là tín hiệu.", { level: 1, size: 11.3, after: 4 }),
    P("Cả ba đã được sửa và kiểm offline (322 test pass) — nhưng chưa chạy lại benchmark, nên chưa có kết quả mới.", { level: 1, size: 11, color: MUTED, after: 8 }),
    P("(d) Còn tồn tại sau đợt sửa. Probe kiểm tra file trực tiếp vẫn chấp nhận response 200 bị rewrite thành công; lỗi planner-stop (20 lần trong chiến dịch) chưa sửa; case 6553 chưa được chứng minh end-to-end. Ba điểm này còn trong TODO, chưa đóng.", { after: 0 }),
  ]);

  box(s, MX, 5.45, CW, 0.8);
  body(s, MX + 0.24, 5.56, CW - 0.48, 0.6, [
    P("Cách đọc con số 0.10. Đây là kết quả của implementation hiện tại, không phải trần của phương pháp — nhưng cũng chưa có bằng chứng nào cho thấy fusion sẽ vượt nuclei sau khi sửa.", { bullet: false, after: 0, size: 11.5 }),
  ]);

  footer(s, 8);

  s.addNotes(
    "Hai lý do, cả hai đều là lý do kỹ thuật, không phải cách nói giảm. " +
    "Thứ nhất: corpus có nhiều lỗi injection — XSS, SQLi, RCE. Với lớp này, applicable chỉ xác nhận được bằng cách gửi payload; không gửi thì câu trả lời trung thực là Unknown. Đó là hệ quả trực tiếp của khung 2 mức. " +
    "Thứ hai: ba lỗi kỹ thuật trong khâu thu thập bằng chứng, tìm qua attribution 21 entry: excerpt cắt mất tín hiệu 12 lần, transport đọc nhầm response 0-byte 6 lần, redirect bị chặn 3 lần. Đã sửa và 322 test offline pass, nhưng chưa chạy lại benchmark. " +
    "Và tôi nói rõ: chưa có bằng chứng nào cho thấy sau khi sửa thì fusion sẽ vượt nuclei. " +
    "Nguồn: notes/fusion-v2-benchmark-results-2026-11-03.md §3–§4; context/CURRENT_STATE.md §140–§142."
  );
}

/* ============================================================ 9. ĐÓNG GÓP */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Đóng góp và giới hạn");
  status(s, "CONFIRMED");

  body(s, MX, 1.42, CW, 2.8, [
    P("(a) Bộ đánh giá tái lập được. 32 CVE, 70 case, nhãn từ reproduce, metric và hash đóng băng cho từng artifact — người khác có thể chạy lại từ đầu và ra cùng kết quả.", { after: 8 }),
    P("(b) Đo đạc trung thực, kể cả kết quả âm. Báo cáo ghi thẳng fusion thua baseline và ghi rõ vì sao, thay vì chọn lượt đẹp nhất hay bỏ ca khó.", { after: 8 }),
    P("(c) Nguyên tắc “Unknown = chưa biết, không phải an toàn”. Được thể chế hoá ngay trong metric: Unknown nằm trong mẫu số recall, không được tính là đúng.", { after: 8 }),
    P("(d) Suy luận Applicable cho nhóm lỗi cấu hình mà không cần payload. Đây là điểm tích cực thật sự của hướng tiếp cận: 3 TP hiện tại của fusion v2 đều thuộc lớp config-observable.", { after: 0 }),
  ]);

  s.addText("Giới hạn đã biết", {
    x: MX, y: 3.72, w: 6.0, h: 0.28,
    fontFace: F_BODY, fontSize: 11.5, bold: true, color: ACCENT, margin: 0, valign: "middle",
  });

  body(s, MX, 4.04, CW, 1.5, [
    P("Chưa phân loại định lượng 32 CVE thành config-observable và injection, nên chưa biết đường không-payload phủ được bao nhiêu phần trăm corpus.", { size: 11.5, after: 4 }),
    P("322 test là số do engineer báo; reviewer chưa tái chạy độc lập. Ground truth do một người chốt, không có labeler thứ hai.", { size: 11.5, after: 4 }),
    P("Chưa tách hoàn toàn tập phát triển và tập đánh giá, nên kết quả mang tính nội bộ chứ chưa phải một kiểm định độc lập.", { size: 11.5, after: 0 }),
  ]);

  box(s, MX, 5.78, CW, 0.64);
  body(s, MX + 0.24, 5.86, CW - 0.48, 0.48, [
    P("KHÔNG tuyên bố “quét tốt hơn nuclei”. Chưa có bằng chứng cho điều đó, và bảng benchmark ở slide 6 đang cho thấy điều ngược lại.", { bullet: false, bold: true, after: 0 }),
  ]);

  footer(s, 9);

  s.addNotes(
    "Bốn đóng góp, và tôi cố ý không đặt con số recall lên đây. " +
    "Một: bộ đánh giá tái lập được. Hai: cách đo trung thực, kể cả khi kết quả âm. Ba: nguyên tắc Unknown không phải an toàn, được thể chế hoá trong metric. Bốn: với lớp lỗi cấu hình, suy luận không cần payload vẫn chốt được Applicable. " +
    "Giới hạn đã biết: chưa phân loại định lượng 32 CVE; 322 test là số engineer báo; ground truth một người chốt. " +
    "Điều tôi KHÔNG tuyên bố: quét tốt hơn nuclei. " +
    "Nguồn: context/PROJECT.md §6; notes/ket-luan-2-muc-2026-11-04.md §5; context/CURRENT_STATE.md §143–§144."
  );
}

/* ============================================================ 10. BƯỚC TỚI */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Bước tiếp theo");
  status(s, "PROPOSED — chưa thực hiện");

  const steps = [
    ["1.  Cắm 7 template nuclei detection/read-only vào Fusion v2, đồng thời chốt vai specialist (dùng hay bỏ).",
      "Đây là phần đang thiếu khiến benchmark vừa rồi đo bản khuyết. Nối xong mới đúng thiết kế “nhiều tool + AI”, và khi đó vai specialist cũng phải có quyết định dứt khoát: giữ WPScan hay bỏ hẳn."],
    ["2.  Phân loại 32 CVE thành config-observable và injection.",
      "Việc này cho biết đường suy luận không-payload thực sự phủ được bao nhiêu ca. Nếu phần lớn corpus là injection thì phải nói rõ giới hạn của hướng tiếp cận, thay vì ngầm hiểu là phủ được tất cả."],
    ["3.  Chạy lại benchmark sau khi hiện thực đúng thiết kế.",
      "Chỉ khi đó so sánh fusion với nuclei mới có nghĩa. Kết quả hiện tại là mốc của bản chưa đủ tool, không phải kết luận về phương pháp."],
  ];
  steps.forEach((st, i) => {
    const y = 1.5 + i * 1.55;
    s.addText(st[0], {
      x: MX, y, w: CW, h: 0.32,
      fontFace: F_BODY, fontSize: 12.5, bold: true, color: INK, margin: 0, valign: "middle",
    });
    s.addText(st[1], {
      x: MX + 0.28, y: y + 0.33, w: CW - 0.28, h: 0.7,
      fontFace: F_BODY, fontSize: 12, color: MUTED, margin: 0, valign: "top", lineSpacingMultiple: 1.12,
    });
  });

  box(s, MX, 5.95, CW, 0.66);
  body(s, MX + 0.24, 6.04, CW - 0.48, 0.5, [
    P("Chưa có kết quả mới từ ba việc này. Mọi số liệu trong báo cáo vẫn là kết quả của implementation ngày 03/11/2026.", { bullet: false, after: 0, size: 11.5 }),
  ]);

  footer(s, 10);

  s.addNotes(
    "Ba việc, theo thứ tự phụ thuộc. " +
    "Một: nối 7 template nuclei detection/read-only vào Fusion v2 và chốt vai specialist — đây chính là phần đang thiếu. " +
    "Hai: phân loại 32 CVE thành config-observable và injection, để biết đường không-payload phủ được bao nhiêu. " +
    "Ba: chạy lại benchmark trên bản đủ tool — chỉ khi đó so sánh mới có nghĩa. " +
    "Cả ba đang ở trạng thái PROPOSED, chưa có kết quả mới. " +
    "Nguồn: context/TODO.md; context/DECISIONS.md D-072 (phần Open); context/CURRENT_STATE.md §144."
  );
}

/* ------------------------------------------------------------------ write */

pptx.writeFile({ fileName: OUT }).then(() => {
  console.log("WROTE", OUT);
}).catch((e) => {
  console.error(e);
  process.exit(1);
});

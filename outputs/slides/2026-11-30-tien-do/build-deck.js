/**
 * build-deck.js — Báo cáo kết quả gần đây & dự định (30/11/2026)
 *
 * 5 slide, 16:9. Phong cách theo deck 2026-11-04-tien-do:
 *   nền trắng, chữ gần đen, MỘT màu nhấn navy cho tiêu đề + header bảng;
 *   hộp viền mảnh thay card; không nền khối màu, không chip, không icon.
 *
 * LƯU Ý KỸ THUẬT: pptxgenjs 4.0.1 ghi thêm <a:pPr> thứ hai khi một paragraph
 * có nhiều run (inline bold) → pPr thứ hai đè bullet/indent và làm OOXML sai.
 * Vì vậy mỗi paragraph ở đây dùng ĐÚNG MỘT run; nhấn mạnh bằng paragraph
 * in đậm riêng.
 *
 * Chạy: node build-deck.js
 * Nguồn số liệu: xem traceability-map.md
 */

const pptxgen = require("pptxgenjs");
const path = require("path");

const OUT = path.join(__dirname, "2026-11-30-tien-do.pptx");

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
pptx.author = "Đồ án tốt nghiệp";
pptx.company = "Đồ án tốt nghiệp";
pptx.title = "Đánh giá khả năng áp dụng CVE đối với hệ thống web — báo cáo 2026-11-30";
pptx.subject = "Kết quả gần đây và dự định tiếp theo";
pptx.theme = { headFontFace: F_HEAD, bodyFontFace: F_BODY };

/* ------------------------------------------------------------------ helpers */

function title(s, text, size) {
  s.addText(text, {
    x: MX, y: 0.42, w: 9.55, h: 0.86,
    fontFace: F_HEAD, fontSize: size || 25, bold: true, color: ACCENT,
    margin: 0, valign: "top", lineSpacingMultiple: 1.05,
  });
}

function status(s, text) {
  if (!text) return;
  s.addText(text, {
    x: 9.85, y: 0.5, w: 2.58, h: 0.3,
    fontFace: F_BODY, fontSize: 8.5, bold: true, color: MUTED,
    align: "right", charSpacing: 1, margin: 0, valign: "middle",
  });
}

function footer(s, n) {
  s.addText("Đánh giá CVE cho hệ thống web  ·  2026-11-30", {
    x: MX, y: 7.06, w: 7.6, h: 0.24,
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

/** đường kẻ mảnh, trung tính (không phải accent stripe) */
function rule(s, x, y, w) {
  s.addShape(pptx.ShapeType.line, {
    x, y, w, h: 0,
    line: { color: LINE, width: 0.75 },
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

  s.addText("BÁO CÁO VỚI GIẢNG VIÊN HƯỚNG DẪN", {
    x: MX, y: 0.72, w: 8.4, h: 0.28,
    fontFace: F_BODY, fontSize: 9.5, bold: true, color: MUTED,
    charSpacing: 1.4, margin: 0, valign: "middle",
  });

  s.addText("Đánh giá khả năng áp dụng CVE đối với hệ thống web", {
    x: MX, y: 1.08, w: 11.4, h: 1.45,
    fontFace: F_HEAD, fontSize: 30, bold: true, color: ACCENT,
    margin: 0, valign: "top", lineSpacingMultiple: 1.05,
  });

  s.addText("Kết quả gần đây & dự định tiếp theo", {
    x: MX, y: 2.62, w: 10.6, h: 0.42,
    fontFace: F_BODY, fontSize: 17, color: INK, margin: 0, valign: "middle",
  });

  s.addText("30/11/2026", {
    x: MX, y: 3.08, w: 6.0, h: 0.3,
    fontFace: F_BODY, fontSize: 12, color: MUTED, margin: 0, valign: "middle",
  });

  const items = [
    ["01", "Kết quả benchmark", "63 ca đo đầy đủ, ngày 26/11/2026"],
    ["02", "Việc đã làm", "Từ 23/11 đến 29/11/2026"],
    ["03", "Dự định", "Quyển đồ án, mở rộng dữ liệu, tự động hoá mẫu"],
  ];
  const bw = 3.6;
  const gap = 0.36;
  items.forEach((it, i) => {
    const x = MX + i * (bw + gap);
    box(s, x, 4.15, bw, 1.3);
    s.addText(it[0], {
      x: x + 0.24, y: 4.32, w: 0.7, h: 0.26,
      fontFace: F_BODY, fontSize: 10, bold: true, color: MUTED,
      charSpacing: 1, margin: 0, valign: "middle",
    });
    s.addText(it[1], {
      x: x + 0.24, y: 4.6, w: bw - 0.48, h: 0.32,
      fontFace: F_HEAD, fontSize: 14, bold: true, color: ACCENT,
      margin: 0, valign: "middle",
    });
    s.addText(it[2], {
      x: x + 0.24, y: 4.96, w: bw - 0.48, h: 0.52,
      fontFace: F_BODY, fontSize: 10.5, color: INK,
      margin: 0, valign: "top", lineSpacingMultiple: 1.1,
    });
  });

  s.addText("Mọi số liệu trong báo cáo truy vết được tới file nguồn trong workspace — xem traceability-map.md kèm theo.", {
    x: MX, y: 6.25, w: 11.3, h: 0.3,
    fontFace: F_BODY, fontSize: 9.5, color: MUTED, margin: 0, valign: "middle",
  });

  footer(s, 1);

  s.addNotes(
    "Chào thầy/cô. Báo cáo này gồm ba phần: kết quả benchmark mới nhất đo ngày 26/11, " +
    "những việc đã làm trong tuần 23–29/11, và dự định tiếp theo. " +
    "Điểm chính cần nhớ: tỷ lệ phát hiện đúng của cách hợp nhất bằng chứng khi có công cụ đã lên 51,7% (15/29 ca), " +
    "không có kết quả sai; nhưng một phần độ tăng đến từ mẫu quét do người viết tay, nên phải đọc con số này một cách thận trọng. " +
    "Nguồn: experiments/fusion-v2/arm-u/benchmark-n63/offline-review/RUN-REPORT-D103-2026-11-26.md; " +
    "context/HANDOFF-NEXT-PHASE-2026-11-28.md §2–§3."
  );
}

/* ============================================================ 2. BENCHMARK */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Kết quả benchmark mới nhất — 63 ca, đo 26/11/2026");
  status(s, "CONFIRMED");

  body(s, MX, 1.24, CW, 0.45, [
    P("29 ca thật sự dính trong 63 ca được đo; cả ba cách đều không kết luận sai ca nào.", { bullet: false, color: MUTED, size: 12.5, after: 0 }),
  ]);

  const rows = [
    ["Cách làm", "Phát hiện đúng", "Kết quả sai"],
    ["Công cụ quét riêng", "34,5%  (10/29)", "0"],
    ["Hợp nhất bằng chứng — không dùng công cụ", "27,6%  (8/29)", "0"],
    ["Hợp nhất bằng chứng — có công cụ", "51,7%  (15/29)", "0"],
  ];
  const trs = rows.map((r, i) => r.map((c, j) => ({
    text: c,
    options: i === 0
      ? { bold: true, color: WHITE, fill: { color: ACCENT }, fontSize: 10.5, align: j === 0 ? "left" : "center" }
      : {
          color: i === 3 ? ACCENT : INK,
          fontSize: i === 3 ? 12 : 11.5,
          bold: i === 3 || j === 0,
          align: j === 0 ? "left" : "center",
        },
  })));

  s.addTable(trs, {
    x: MX, y: 1.86,
    colW: [3.85, 2.05, 1.35],
    rowH: [0.44, 0.62, 0.78, 0.72],
    border: { type: "solid", color: LINE, pt: 0.75 },
    fontFace: F_BODY, fontSize: 11.5, color: INK,
    valign: "middle", margin: 0.08, autoPage: false,
  });

  s.addText("F1 ≈ 0,68  ·  bao phủ 46%  ·  0 kết quả sai", {
    x: MX, y: 4.62, w: 7.2, h: 0.3,
    fontFace: F_BODY, fontSize: 10.5, color: MUTED, margin: 0, valign: "middle",
  });

  s.addText("51,7%", {
    x: 8.55, y: 1.78, w: 3.9, h: 0.95,
    fontFace: F_HEAD, fontSize: 46, bold: true, color: ACCENT,
    margin: 0, valign: "middle",
  });

  s.addText("tỷ lệ phát hiện đúng của cách hợp nhất bằng chứng khi có công cụ", {
    x: 8.55, y: 2.76, w: 3.8, h: 0.72,
    fontFace: F_BODY, fontSize: 11.5, color: INK,
    margin: 0, valign: "top", lineSpacingMultiple: 1.15,
  });

  s.addText("cao hơn 13,8 điểm phần trăm so với 37,9% (11 ca) trước đó", {
    x: 8.55, y: 3.55, w: 3.8, h: 0.6,
    fontFace: F_BODY, fontSize: 10.5, color: MUTED,
    margin: 0, valign: "top", lineSpacingMultiple: 1.15,
  });

  rule(s, MX, 5.28, CW);

  body(s, MX, 5.46, CW, 1.1, [
    P("Tăng từ 37,9% (11 ca) lên 51,7% nhờ quan sát có xác thực (+4 ca phát hiện đúng, +1 ca loại đúng, 0 ca sai).", { bullet: false, size: 12.5, after: 8 }),
    P("Tỷ lệ phát hiện đúng = số ca dính được kết luận đúng trên 29 ca dính; ca bỏ trắng (Unknown) vẫn nằm trong mẫu số. Kết quả sai = kết luận “dính” khi nhãn chuẩn là không dính. Công cụ quét chạy không tài khoản; hai dòng hợp nhất dùng tài khoản lab cấp sẵn — khác biệt về quyền truy cập, không chỉ về thuật toán.", { bullet: false, size: 9.5, color: MUTED, after: 0 }),
  ]);

  footer(s, 2);

  s.addNotes(
    "Bảng có ba dòng, cùng một bộ 63 ca đo ngày 26/11. Cột phải là kết quả sai — cả ba đều bằng 0. " +
    "Công cụ quét riêng đạt 34,5% (10/29); hợp nhất bằng chứng khi không dùng công cụ đạt 27,6% (8/29); " +
    "khi có công cụ thì 51,7% (15/29), F1 khoảng 0,68, bao phủ 46%. " +
    "Mức tăng so với trước là nhờ quan sát có xác thực: bốn ca phát hiện đúng mới, một ca loại đúng, không ca sai. " +
    "Cần nói rõ: ca Unknown vẫn nằm trong mẫu số, nên 51,7% không phải đã phủ hết. " +
    "Một khác biệt nữa phải nói: dòng công cụ quét chạy không có tài khoản, còn hai dòng hợp nhất dùng tài khoản lab cấp sẵn — nên đây không phải so sánh thuần thuật toán trên cùng quyền truy cập. " +
    "Nguồn: experiments/fusion-v2/arm-u/benchmark-n63/offline-review/RUN-REPORT-D103-2026-11-26.md §4; " +
    "experiments/fusion-v2/arm-u/benchmark-n63/offline-review/TARGETED-MEASURE-GD4-D103-2026-11-26.md."
  );
}

/* ============================================================ 3. ĐÃ LÀM */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Đã làm gần đây — 23/11 → 29/11");
  status(s, "CONFIRMED");

  const items = [
    {
      n: "01",
      head: "Triển khai quan sát có xác thực cho 4 trường hợp lỗ hổng cần quyền",
      detail: "XXE của WordPress (CVE-2021-29447); RCE Drupal (CVE-2019-6340) qua hai đường REST và JSON:API; Drupalgeddon3 (CVE-2018-7602). Đăng nhập bằng tài khoản lab cấp sẵn, kiểm tra quyền thật của tác nhân, đăng xuất và khôi phục trạng thái sau mỗi ca.",
    },
    {
      n: "02",
      head: "Thử để mô hình ngôn ngữ tự chẩn đoán mẫu quét bị lỗi — đúng 2/2 ca chưa từng thấy",
      detail: "Đưa bản ghi thô của mẫu không khớp; mô hình phân loại đúng nguyên nhân (mẫu thiếu tín hiệu, sai đường dẫn, hay do môi trường). Thử tự sửa mẫu trong một lượt: 0/2 — sửa đúng cần vòng đo trong lab.",
    },
    {
      n: "03",
      head: "Đóng gói hệ thống thành công cụ chạy độc lập và đưa mã nguồn lên GitHub",
      detail: "Lệnh fusion-v2 kèm chế độ demo offline, không cần lab. Kho mã công khai tại github.com/duongduke/Research, đã cập nhật bản phương pháp mới nhất.",
    },
  ];

  items.forEach((it, i) => {
    const y = 1.58 + i * 1.72;
    rule(s, MX, y - 0.14, CW);
    s.addText(it.n, {
      x: MX, y: y - 0.02, w: 0.5, h: 0.32,
      fontFace: F_BODY, fontSize: 12, bold: true, color: MUTED,
      charSpacing: 1, margin: 0, valign: "middle",
    });
    s.addText(it.head, {
      x: 1.52, y: y - 0.04, w: 10.85, h: 0.36,
      fontFace: F_HEAD, fontSize: 14.5, bold: true, color: ACCENT,
      margin: 0, valign: "middle",
    });
    s.addText(it.detail, {
      x: 1.52, y: y + 0.38, w: 10.6, h: 1.05,
      fontFace: F_BODY, fontSize: 11.5, color: INK,
      margin: 0, valign: "top", lineSpacingMultiple: 1.15,
    });
  });

  footer(s, 3);

  s.addNotes(
    "Ba việc trong tuần. Một: mở quan sát có xác thực cho bốn trường hợp cần quyền — XXE của WordPress, Drupal RCE qua hai đường REST và JSON:API, và Drupalgeddon3. " +
    "Điểm quan trọng là quyền của tác nhân được kiểm tra thật, không suy từ tên ca; phiên đăng xuất và trạng thái khôi phục sau mỗi ca. " +
    "Hai: thử để mô hình tự chẩn đoán vì sao một mẫu quét không khớp — đúng cả 2/2 ca chưa từng đưa vào ví dụ. Nhưng khi để mô hình tự sửa mẫu trong một lượt thì 0/2, vì tín hiệu đúng chỉ biết qua đo lab. " +
    "Ba: đóng gói thành công cụ dòng lệnh có chế độ demo offline, và đưa mã nguồn lên GitHub. " +
    "Lưu ý: phần đóng gói mới nằm trong workspace, chưa nằm trong lần commit đã đẩy; kho đang ở bản phương pháp mới nhất. " +
    "Nguồn: offline-review/RUN-REPORT-D103-2026-11-26.md; offline-review/GD4-JSONAPI-PREFLIGHT-2026-11-26.md; " +
    "offline-review/TARGETED-D115-B3LITE-2026-11-27.md; offline-review/NOTE-d115-skill-and-capability-check-2026-11-27.md; " +
    "experiments/fusion-v2/TOOL-README.md; experiments/fusion-v2/pyproject.toml."
  );
}

/* ============================================================ 4. PHÁT HIỆN */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Phát hiện quan trọng — đọc trung thực");
  status(s, "CONFIRMED");

  box(s, MX, 1.42, 11.5, 1.7);
  s.addText("“Một phần độ tăng đến từ mẫu quét do người viết tay — cần tự động hoá việc sinh mẫu để so sánh công bằng với công cụ quét gốc.”", {
    x: MX + 0.3, y: 1.56, w: 10.9, h: 1.42,
    fontFace: F_HEAD, fontSize: 21, color: ACCENT,
    margin: 0, valign: "middle", lineSpacingMultiple: 1.15,
  });

  s.addText("Chuyện gì đã xảy ra", {
    x: MX, y: 3.42, w: 5.3, h: 0.3,
    fontFace: F_BODY, fontSize: 11.5, bold: true, color: ACCENT,
    margin: 0, valign: "middle",
  });
  body(s, MX, 3.76, 5.3, 1.5, [
    P("2 trong 4 ca phát hiện đúng mới (Drupal 6340 qua REST và JSON:API) nhờ mẫu viết tay sau khi đã xem kết quả. Bộ mẫu có sẵn của công cụ quét không có đường này; các đợt trước cũng đã thêm mẫu cho 6553 và 41773.", { bullet: false, size: 11.5, after: 0 }),
  ]);

  s.addText("Vì sao quan trọng", {
    x: 6.55, y: 3.42, w: 5.3, h: 0.3,
    fontFace: F_BODY, fontSize: 11.5, bold: true, color: ACCENT,
    margin: 0, valign: "middle",
  });
  body(s, 6.55, 3.76, 5.3, 1.5, [
    P("51,7% là “hệ thống + công sức viết mẫu”, chưa phải năng lực thuần của phương pháp. So sánh chỉ công bằng khi mẫu được sinh tự động lúc chạy và có đối chứng bản dính / bản vá.", { bullet: false, size: 11.5, after: 0 }),
  ]);

  box(s, MX, 5.42, 11.5, 0.9);
  body(s, MX + 0.26, 5.54, 11.0, 0.7, [
    P("Đã thử: để mô hình tự sửa mẫu trong một lượt — 0/2 ca thu hồi.", { bullet: false, bold: true, size: 11, color: ACCENT, after: 3 }),
    P("Tự động hoá cần vòng lặp đo trong lab, không phải một lần; đây là hướng dự định ở slide sau.", { bullet: false, size: 10.5, color: MUTED, after: 0 }),
  ]);

  footer(s, 4);

  s.addNotes(
    "Đây là phần cần nói thẳng. Con số 51,7% có một phần đến từ mẫu quét do người viết tay: hai trong bốn ca mới — Drupal 6340 qua REST và JSON:API — nhờ mẫu được viết sau khi đã xem kết quả; bộ mẫu có sẵn của công cụ quét không có đường này. " +
    "Các đợt trước cũng đã thêm mẫu cho 6553 và 41773. Vì vậy con số phải được đọc là “hệ thống cộng công sức viết mẫu”, không phải năng lực thuần. " +
    "Chúng tôi đã thử để mô hình tự sửa mẫu trong một lượt: 0/2 ca thu hồi, vì tín hiệu đúng chỉ biết qua đo lab. " +
    "Nguồn: context/HANDOFF-NEXT-PHASE-2026-11-28.md §3; RUN-REPORT-D103-2026-11-26.md §5; " +
    "offline-review/TARGETED-D115-B3LITE-2026-11-27.md; offline-review/NOTE-d115-b3lite-derived-templates-2026-11-27.md."
  );
}

/* ============================================================ 5. DỰ ĐỊNH */

{
  const s = pptx.addSlide();
  s.background = { color: WHITE };
  title(s, "Dự định tiếp theo");
  status(s, "PROPOSED");

  body(s, MX, 1.24, CW, 0.4, [
    P("Ba việc theo thứ tự ưu tiên; chưa có kết quả cho cả ba.", { bullet: false, color: MUTED, size: 12, after: 0 }),
  ]);

  const items = [
    {
      n: "1",
      head: "Viết quyển đồ án tốt nghiệp",
      detail: "Mở đầu, tổng quan, phương pháp. Chương phương pháp trình bày khung kết luận 2 mức, luật hợp nhất bằng chứng, bộ dữ liệu 32 CVE / 63 ca và cách chấm điểm.",
    },
    {
      n: "2",
      head: "Mở rộng bộ dữ liệu lên 60+ CVE trên nhiều nền tảng",
      detail: "Node.js, Java, Python; CVE công bố 2024–2026. Ưu tiên ca có phiên bản quan sát được và có payload khả thi, để không bị chặn trần bởi bộ 32 CVE hiện tại.",
    },
    {
      n: "3",
      head: "Tự động hoá sinh mẫu quét (hướng khai thác, có kiểm soát an toàn)",
      detail: "Mô hình đề xuất yêu cầu; payload cố định chỉ đọc; đối chứng bản dính / bản vá trước khi dùng; vượt phạm vi thì dừng.",
    },
  ];

  items.forEach((it, i) => {
    const y = 1.78 + i * 1.27;
    s.addText(it.n, {
      x: MX, y: y - 0.02, w: 0.45, h: 0.42,
      fontFace: F_HEAD, fontSize: 22, bold: true, color: ACCENT,
      margin: 0, valign: "middle",
    });
    s.addText(it.head, {
      x: 1.5, y: y - 0.02, w: 10.8, h: 0.38,
      fontFace: F_HEAD, fontSize: 15, bold: true, color: INK,
      margin: 0, valign: "middle",
    });
    s.addText(it.detail, {
      x: 1.5, y: y + 0.4, w: 10.6, h: 0.72,
      fontFace: F_BODY, fontSize: 11.5, color: MUTED,
      margin: 0, valign: "top", lineSpacingMultiple: 1.15,
    });
  });

  box(s, MX, 5.7, 11.5, 0.82);
  body(s, MX + 0.26, 5.82, 11.0, 0.6, [
    P("Điều kiện giữ nguyên khi mở rộng", { bullet: false, bold: true, size: 11, color: ACCENT, after: 3 }),
    P("Nhãn chuẩn không đổi theo kết quả mới; mọi con số phải đo lại trên bộ dữ liệu mở rộng; Unknown vẫn là câu trả lời hợp lệ, không bị ép thành “an toàn”.", { bullet: false, size: 10.5, color: INK, after: 0 }),
  ]);

  footer(s, 5);

  s.addNotes(
    "Ba việc tiếp theo, đều là dự định, chưa có kết quả. Một: viết quyển đồ án — mở đầu, tổng quan, phương pháp; chương phương pháp sẽ trình bày khung kết luận 2 mức, luật hợp nhất bằng chứng và cách chấm. " +
    "Hai: mở rộng bộ dữ liệu lên hơn 60 CVE, thêm Node.js, Java, Python và CVE 2024–2026, ưu tiên ca quan sát được phiên bản và có payload khả thi. " +
    "Ba: tự động hoá sinh mẫu quét theo hướng khai thác nhưng có kiểm soát — payload cố định chỉ đọc, đối chứng bản dính và bản vá trước khi dùng. " +
    "Điều kiện giữ nguyên: nhãn chuẩn không đổi, số mới phải đo lại, và Unknown vẫn là câu trả lời hợp lệ. " +
    "Nguồn: context/TODO.md (mục commit/publish + nâng data >60 CVE); context/CURRENT_STATE.md §250, §255; " +
    "context/HANDOFF-NEXT-PHASE-2026-11-28.md §5."
  );
}

pptx.writeFile({ fileName: OUT }).then((f) => {
  console.log("WROTE", f);
});

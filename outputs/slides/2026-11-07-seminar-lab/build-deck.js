/**
 * RQ-C1 — Seminar lab deck (07/11/2026)
 * 10 slides, 16:9. Build: node build-deck.js
 * All numbers trace to experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json
 */
const pptxgen = require("pptxgenjs");

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.333 x 7.5 in
pres.author = "RQ-C1";
pres.company = "RQ-C1";
pres.title = "Đánh giá khả năng áp dụng CVE cho website";
pres.subject = "Seminar lab 2026-11-07";

// ---------- palette ----------
const INK = "0E1F33";
const NAVY = "1C3A5E";
const BODY = "2A3746";
const MUTED = "68727F";
const LINE = "D9DEE4";
const SOFT = "F5F7F9";
const ACCENT = "B45309";
const ACCENT_L = "E9A94A";
const RED = "A32A22";
const GREEN = "1E6B50";
const GRAY = "7B8592";
const WHITE = "FFFFFF";

const TITLE_FONT = "Cambria";
const BODY_FONT = "Calibri";
const MONO = "Courier New";

const FOOTER = "RQ-C1 · seminar lab · 2026-11-07";

// ---------- helpers ----------
function footer(slide, n, dark) {
  const c = dark ? "5E7086" : MUTED;
  slide.addText(FOOTER, {
    x: 0.7, y: 7.12, w: 7, h: 0.24,
    fontFace: BODY_FONT, fontSize: 8.5, color: c, margin: 0, valign: "middle",
  });
  slide.addText(String(n).padStart(2, "0"), {
    x: 11.95, y: 7.12, w: 0.68, h: 0.24,
    fontFace: BODY_FONT, fontSize: 8.5, color: c, align: "right", margin: 0, valign: "middle",
  });
}

function title(slide, text, size) {
  slide.addText(text, {
    x: 0.7, y: 0.46, w: 11.2, h: 0.72,
    fontFace: TITLE_FONT, fontSize: size || 32, bold: true, color: INK,
    margin: 0, valign: "middle",
  });
}

function tag(slide, text, color) {
  slide.addText(text, {
    x: 9.55, y: 0.55, w: 3.1, h: 0.28,
    fontFace: BODY_FONT, fontSize: 9.5, bold: true, color: color || ACCENT,
    align: "right", charSpacing: 1.2, margin: 0, valign: "middle",
  });
}

function block(s, o) {
  s.addShape(pres.ShapeType.roundRect, {
    x: o.x, y: o.y, w: o.w, h: o.h,
    fill: { color: o.fill || WHITE },
    line: { color: o.line || LINE, width: o.lw || 1 },
    rectRadius: 0.08,
  });
  const hasSub = !!o.sub;
  s.addText(o.text, {
    x: o.x + 0.1, y: o.y + (hasSub ? 0.1 : 0),
    w: o.w - 0.2, h: hasSub ? o.h * 0.5 : o.h,
    fontFace: BODY_FONT, fontSize: o.size || 13, bold: o.bold !== false,
    color: o.color || INK, align: "center", valign: hasSub ? "middle" : "middle", margin: 0,
  });
  if (hasSub) {
    s.addText(o.sub, {
      x: o.x + 0.1, y: o.y + o.h * 0.52,
      w: o.w - 0.2, h: o.h * 0.42,
      fontFace: BODY_FONT, fontSize: o.subSize || 10, color: o.subColor || MUTED,
      align: "center", valign: "top", margin: 0,
    });
  }
}

function arrow(s, x1, y1, x2, y2, color) {
  s.addShape(pres.ShapeType.line, {
    x: x1, y: y1,
    w: Math.max(0.001, x2 - x1),
    h: Math.max(0.001, y2 - y1),
    line: { color: color || ACCENT, width: 1.4, endArrowType: "triangle" },
  });
}

function hdr(text, align) {
  return {
    text,
    options: {
      fill: { color: NAVY }, color: WHITE, bold: true,
      fontSize: 11.5, align: align || "left", valign: "middle",
    },
  };
}

// =====================================================================
// SLIDE 1 — Bài toán thực tế
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: INK };

  s.addText("SEMINAR LAB  ·  07/11/2026  ·  RQ-C1", {
    x: 0.8, y: 0.5, w: 8.5, h: 0.28,
    fontFace: BODY_FONT, fontSize: 11, bold: true, color: ACCENT_L,
    charSpacing: 1.6, margin: 0, valign: "middle",
  });

  s.addText("Đánh giá khả năng áp dụng CVE cho website", {
    x: 0.8, y: 0.92, w: 11.6, h: 0.42,
    fontFace: TITLE_FONT, fontSize: 21, color: "C7D2DF", margin: 0, valign: "middle",
  });
  s.addText("— từ so khớp phiên bản đến bằng chứng HTTP", {
    x: 0.8, y: 1.33, w: 11.6, h: 0.38,
    fontFace: TITLE_FONT, fontSize: 17, italic: true, color: "8FA1B5", margin: 0, valign: "middle",
  });

  s.addText("“Plugin ở bản có lỗi bypass 2FA. Nếu website tắt 2FA thì lỗi có áp dụng ở đây không?”", {
    x: 0.8, y: 2.15, w: 11.5, h: 2.2,
    fontFace: TITLE_FONT, fontSize: 35, bold: true, color: WHITE,
    lineSpacingMultiple: 1.04, margin: 0, valign: "top",
  });

  const items = [
    ["SECURITY", "Nhận tin một CVE có thể liên quan tới website công ty."],
    ["SYSTEM", "Chưa cấp quyền vào server: không SSH, không đọc config."],
    ["CHỈ CÓ", "URL website + mã CVE — đánh giá qua HTTP."],
  ];
  items.forEach(([label, text], i) => {
    const x = 0.8 + i * 4.02;
    s.addText(label, {
      x, y: 4.35, w: 3.6, h: 0.26,
      fontFace: BODY_FONT, fontSize: 9.5, bold: true, color: ACCENT_L,
      charSpacing: 1.4, margin: 0, valign: "middle",
    });
    s.addText(text, {
      x, y: 4.65, w: 3.6, h: 0.95,
      fontFace: BODY_FONT, fontSize: 13.5, color: "C7D2DF", margin: 0, valign: "top",
    });
  });

  s.addText("15–18 phút  ·  demo 3 phút  ·  thảo luận kết quả", {
    x: 0.8, y: 6.45, w: 9, h: 0.3,
    fontFace: BODY_FONT, fontSize: 11.5, color: "8FA1B5", margin: 0, valign: "middle",
  });

  footer(s, 1, true);

  s.addNotes(
`Ý chính: đây là bài toán thực tế, không phải bài tập so version.

Mở đầu: đội Security nhận tin một CVE có thể liên quan tới website công ty. Đội System chưa cấp quyền vào server, nên Security chỉ có hai thứ: URL và mã CVE — và phải đánh giá qua HTTP.
Câu hỏi mở: plugin ở bản có lỗi bypass 2FA; nếu website tắt 2FA thì lỗi có áp dụng ở đây không? Để mọi người đoán một chút — nhiều người sẽ nói "có, vì bản đó dính CVE". Đó chính là chỗ dễ sai.
Hôm nay: 15–18 phút, demo 3 phút ở slide 6, sau đó là phần thảo luận kết quả.

Nguồn: context/PROJECT.md §2–§3; context/DECISIONS.md D-003.`
  );
}

// =====================================================================
// SLIDE 2 — Phiên bản bị ảnh hưởng vs khả năng áp dụng
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: WHITE };
  title(s, "Hai câu hỏi khác nhau — đừng gộp");
  tag(s, "HAI CÂU HỎI · BA KẾT QUẢ");

  const cols = [
    {
      x: 0.7,
      q: "CÂU HỎI 1",
      h: "Bản này có nằm trong dải bị ảnh hưởng?",
      d: "So số phiên bản với dải CVE đã công bố.",
      ex: "9.1.1.1 nằm trong 9.0.0 – 9.1.1.1  →  có",
      exColor: NAVY,
    },
    {
      x: 6.8,
      q: "CÂU HỎI 2",
      h: "Lỗi có thật sự áp dụng ở đây?",
      d: "Kiểm điều kiện triển khai: 2FA, module, quyền, cấu hình.",
      ex: "2FA tắt  →  route bypass không tồn tại  →  không áp dụng",
      exColor: ACCENT,
    },
  ];

  cols.forEach((c) => {
    s.addShape(pres.ShapeType.roundRect, {
      x: c.x, y: 1.55, w: 5.85, h: 3.25,
      fill: { color: WHITE }, line: { color: LINE, width: 1 }, rectRadius: 0.08,
    });
    s.addText(c.q, {
      x: c.x + 0.35, y: 1.75, w: 5.15, h: 0.25,
      fontFace: BODY_FONT, fontSize: 9.5, bold: true, color: ACCENT,
      charSpacing: 1.5, margin: 0, valign: "middle",
    });
    s.addText(c.h, {
      x: c.x + 0.35, y: 2.05, w: 5.15, h: 0.85,
      fontFace: TITLE_FONT, fontSize: 20, bold: true, color: INK,
      lineSpacingMultiple: 1.0, margin: 0, valign: "top",
    });
    s.addText(c.d, {
      x: c.x + 0.35, y: 2.95, w: 5.15, h: 0.55,
      fontFace: BODY_FONT, fontSize: 14, color: BODY, margin: 0, valign: "top",
    });
    s.addShape(pres.ShapeType.roundRect, {
      x: c.x + 0.3, y: 3.55, w: 5.25, h: 0.95,
      fill: { color: SOFT }, line: { color: SOFT, width: 0 }, rectRadius: 0.06,
    });
    s.addText(c.ex, {
      x: c.x + 0.45, y: 3.6, w: 4.95, h: 0.85,
      fontFace: BODY_FONT, fontSize: 13.5, bold: true, color: c.exColor,
      margin: 0, valign: "middle",
    });
  });

  const chips = [
    { label: "Applicable", sub: "lỗi có thật trong deployment", color: RED },
    { label: "Not Applicable", sub: "có bằng chứng chặn", color: GREEN },
    { label: "Unknown", sub: "chưa đủ bằng chứng", color: GRAY },
  ];
  chips.forEach((c, i) => {
    const x = 0.7 + i * 4.02;
    s.addShape(pres.ShapeType.roundRect, {
      x, y: 5.12, w: 3.7, h: 0.72,
      fill: { color: WHITE }, line: { color: c.color, width: 1.2 }, rectRadius: 0.08,
    });
    s.addText(c.label, {
      x: x + 0.18, y: 5.16, w: 3.35, h: 0.34,
      fontFace: BODY_FONT, fontSize: 14, bold: true, color: c.color,
      margin: 0, valign: "middle",
    });
    s.addText(c.sub, {
      x: x + 0.18, y: 5.48, w: 3.35, h: 0.3,
      fontFace: BODY_FONT, fontSize: 10.5, color: MUTED, margin: 0, valign: "middle",
    });
  });

  s.addText("Unknown là bỏ phiếu trắng trung thực — phải ghi rõ còn thiếu bằng chứng gì. KHÔNG phải “an toàn”.", {
    x: 0.7, y: 6.12, w: 11.9, h: 0.45,
    fontFace: BODY_FONT, fontSize: 14.5, bold: true, color: BODY, margin: 0, valign: "middle",
  });

  footer(s, 2);

  s.addNotes(
`Ý chính: hai câu hỏi khác nhau, đừng gộp.

Câu 1 là "bản này có nằm trong dải bị ảnh hưởng?" — chỉ cần so số phiên bản với dải CVE công bố. Ví dụ 9.1.1.1 nằm trong 9.0.0–9.1.1.1, trả lời "có".
Câu 2 là "lỗi có thật sự áp dụng ở deployment này?" — phải kiểm điều kiện triển khai: 2FA bật hay tắt, module có bật không, quyền, cấu hình.
Với ví dụ: 2FA tắt thì route bypass không được đăng ký, nên lỗi không áp dụng — dù phiên bản vẫn nằm trong dải.
Đầu ra luôn là ba giá trị. Unknown là bỏ phiếu trắng trung thực: nó phải nói còn thiếu bằng chứng gì. Unknown KHÔNG phải "an toàn".

Nguồn: context/PROJECT.md §7; notes/ket-luan-2-muc-2026-11-04.md; context/DECISIONS.md D-072.`
  );
}

// =====================================================================
// SLIDE 3 — Cách làm thí nghiệm trong lab
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: WHITE };
  title(s, "Trong lab: một CVE có thể thành nhiều ca");

  const y = 1.85, h = 1.5;
  block(s, { x: 0.7, y, w: 2.15, h, text: "1 CVE", sub: "một lỗ hổng đã công bố", size: 16, subSize: 10.5 });
  arrow(s, 2.85, y + h / 2, 3.35, y + h / 2);

  block(s, { x: 3.35, y, w: 3.15, h, text: "n ca", sub: "khác build hoặc khác cấu hình", size: 16, subSize: 10.5, line: NAVY });
  arrow(s, 6.5, y + h / 2, 7.0, y + h / 2);

  block(s, { x: 7.0, y, w: 2.45, h, text: "Scanner", sub: "chỉ gửi HTTP, không SSH", size: 16, subSize: 10.5, line: NAVY });
  arrow(s, 9.45, y + h / 2, 9.95, y + h / 2, GRAY);

  block(s, { x: 9.95, y, w: 2.7, h, text: "Người vận hành", sub: "ground truth riêng", size: 15, subSize: 10.5, line: ACCENT, color: ACCENT });

  // boundary between scanner plane and GT plane
  s.addShape(pres.ShapeType.line, {
    x: 9.7, y: 1.7, w: 0.001, h: 1.95,
    line: { color: GRAY, width: 1, dashType: "dash" },
  });
  s.addText("GT chỉ để chấm, không phải input", {
    x: 9.95, y: 3.48, w: 2.7, h: 0.24,
    fontFace: BODY_FONT, fontSize: 9, color: ACCENT, align: "left", margin: 0, valign: "middle",
  });

  const lines = [
    "Cùng plugin 9.1.1.1: 2FA bật / 2FA tắt là hai ca, hai ground truth.",
    "Scanner không SSH, không đọc database, không xem config.",
    "Ground truth lấy từ config server + repro, chấm sau khi scanner đã chạy.",
    "Toàn bộ lab chạy loopback-only, không ra Internet.",
  ];
  s.addText(lines.map((t, i) => ({
    text: t,
    options: {
      bullet: { code: "2022" }, breakLine: i < lines.length - 1,
      paraSpaceAfter: 8, fontSize: 14.5, color: BODY,
    },
  })), {
    x: 0.85, y: 4.15, w: 11.2, h: 1.75,
    fontFace: BODY_FONT, margin: 0, valign: "top",
  });

  s.addText("Benchmark HTTP trong lab kiểm soát  ·  70 ca  ·  32 CVE  ·  65 ca chấm điểm", {
    x: 0.7, y: 6.15, w: 11.9, h: 0.35,
    fontFace: BODY_FONT, fontSize: 11.5, color: MUTED, margin: 0, valign: "middle",
  });

  footer(s, 3);

  s.addNotes(
`Ý chính: trong lab, một CVE có thể sinh nhiều ca.

Cùng một CVE nhưng khác build hoặc khác cấu hình là hai ca khác nhau, có ground truth khác nhau. Ví dụ cùng plugin 9.1.1.1: 2FA bật là Applicable, 2FA tắt là Not Applicable.
Scanner chỉ được nhìn qua HTTP: không SSH, không đọc database, không xem config. Ground truth do người vận hành xác minh riêng bằng config server và repro — chỉ dùng để chấm, không đưa vào input của scanner.
Toàn bộ lab chạy loopback-only, không ra Internet.
Hiện tại có 70 ca lab, 32 CVE; 65 ca vào mẫu số chấm điểm (4 ca config_on bị loại theo D-068, 1 ca Unresolved).

Nguồn: context/PROJECT.md §2; notes/ground-truth-protocol.md; context/CURRENT_STATE.md §156.`
  );
}

// =====================================================================
// SLIDE 4 — Năm cách đối chiếu
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: WHITE };
  title(s, "Năm cách đối chiếu — mỗi cách một nguồn");
  tag(s, "5 BASELINE CỦA ĐỀ TÀI");

  const rows = [
    ["CPE", "Đọc CPE trong NVD; so version quan sát được với dải CPE."],
    ["Advisory", "Đọc bản tin nhà cung cấp; so với dải affected / fixed."],
    ["Patch", "Đọc bản vá, changelog; suy ra bản nào đã được vá."],
    ["Advisory + quan sát", "Advisory xác định build; gửi HTTP để kiểm điều kiện triển khai."],
    ["Nuclei", "Chạy template CVE đã pin; match = thấy tín hiệu ảnh hưởng."],
  ];

  const y0 = 1.55, rh = 0.94;
  rows.forEach(([name, desc], i) => {
    const y = y0 + i * rh;
    s.addShape(pres.ShapeType.roundRect, {
      x: 0.75, y: y + 0.2, w: 0.44, h: 0.44,
      fill: { color: NAVY }, line: { color: NAVY, width: 0 }, rectRadius: 0.06,
    });
    s.addText(String(i + 1), {
      x: 0.75, y: y + 0.2, w: 0.44, h: 0.44,
      fontFace: BODY_FONT, fontSize: 13, bold: true, color: WHITE,
      align: "center", valign: "middle", margin: 0,
    });
    s.addText(name, {
      x: 1.42, y, w: 3.25, h: 0.84,
      fontFace: BODY_FONT, fontSize: 15.5, bold: true, color: INK,
      margin: 0, valign: "middle",
    });
    s.addText(desc, {
      x: 4.85, y, w: 7.6, h: 0.84,
      fontFace: BODY_FONT, fontSize: 14, color: BODY, margin: 0, valign: "middle",
    });
    if (i < rows.length - 1) {
      s.addShape(pres.ShapeType.line, {
        x: 0.7, y: y + rh - 0.02, w: 11.95, h: 0.001,
        line: { color: LINE, width: 0.75 },
      });
    }
  });

  s.addText("Nguồn: NVD (nvd.nist.gov)  ·  Wordfence — CVE-2024-10924  ·  ProjectDiscovery — Nuclei docs", {
    x: 0.7, y: 6.4, w: 11.9, h: 0.3,
    fontFace: BODY_FONT, fontSize: 10, color: MUTED, margin: 0, valign: "middle",
  });

  footer(s, 4);

  s.addNotes(
`Ý chính: có năm cách đối chiếu, mỗi cách chỉ dùng một nguồn.

CPE: đọc CPE trong NVD rồi so version quan sát được với dải CPE. Advisory: đọc bản tin nhà cung cấp, so với dải affected/fixed. Patch: đọc bản vá và changelog để suy ra bản nào đã vá.
Hai cách còn lại mạnh hơn: advisory + quan sát HTTP — advisory xác định build, rồi gửi HTTP để kiểm điều kiện triển khai. Nuclei — chạy template CVE đã pin, match nghĩa là thấy tín hiệu ảnh hưởng.
Đây là 5 baseline của đề tài. Tài liệu thật: NVD, bản tin Wordfence cho CVE-2024-10924, tài liệu ProjectDiscovery cho Nuclei.

Năm cách trên đều chỉ dùng MỘT nguồn. Fusion v1 là câu hỏi: nếu gộp nhiều nguồn — vừa đối chiếu build, vừa kiểm điều kiện triển khai qua HTTP — thì có giảm được báo nhầm không?`
  );
}

// =====================================================================
// SLIDE 5 — Fusion v1
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: WHITE };
  title(s, "Fusion v1: gộp nguồn build với bằng chứng HTTP");
  tag(s, "ĐÃ ĐO · 65 CA");

  const srcs = ["CPE (NVD)", "Advisory nhà cung cấp", "Patch / changelog"];
  srcs.forEach((t, i) => {
    const y = 1.75 + i * 0.7;
    s.addShape(pres.ShapeType.roundRect, {
      x: 0.8, y, w: 2.35, h: 0.55,
      fill: { color: WHITE }, line: { color: LINE, width: 1 }, rectRadius: 0.06,
    });
    s.addText(t, {
      x: 0.9, y, w: 2.15, h: 0.55,
      fontFace: BODY_FONT, fontSize: 11.5, bold: true, color: BODY,
      align: "center", valign: "middle", margin: 0,
    });
    arrow(s, 3.15, y + 0.275, 3.85, y + 0.275);
  });

  block(s, {
    x: 3.85, y: 2.12, w: 2.6, h: 1.25,
    text: "Đối chiếu build", sub: "B = build có trong dải affected?", size: 15, subSize: 10.5, line: NAVY,
  });

  block(s, {
    x: 7.4, y: 1.85, w: 2.3, h: 0.8,
    text: "Bằng chứng HTTP", sub: "route, module, quyền…", size: 13, subSize: 9.5, line: ACCENT,
  });
  arrow(s, 9.7, 2.25, 10.15, 2.25);
  block(s, {
    x: 10.15, y: 1.85, w: 2.45, h: 0.8,
    text: "Kiểm điều kiện", sub: "P = điều kiện triển khai?", size: 13, subSize: 9.5, line: ACCENT,
  });

  s.addText("B và P là hai câu hỏi độc lập; kết luận cần cả hai.", {
    x: 7.4, y: 2.95, w: 5.2, h: 0.5,
    fontFace: BODY_FONT, fontSize: 12, color: MUTED, margin: 0, valign: "top",
  });

  s.addShape(pres.ShapeType.roundRect, {
    x: 3.85, y: 4.3, w: 8.75, h: 0.8,
    fill: { color: INK }, line: { color: INK, width: 0 }, rectRadius: 0.06,
  });
  s.addText("Verdict:  Applicable  ·  Not Applicable  ·  Unknown", {
    x: 4.0, y: 4.3, w: 8.45, h: 0.8,
    fontFace: BODY_FONT, fontSize: 15, bold: true, color: WHITE,
    align: "center", valign: "middle", margin: 0,
  });

  arrow(s, 5.15, 3.37, 5.15, 4.3);
  arrow(s, 11.37, 2.65, 11.37, 4.3);

  s.addShape(pres.ShapeType.roundRect, {
    x: 0.7, y: 5.45, w: 11.95, h: 1.15,
    fill: { color: SOFT }, line: { color: SOFT, width: 0 }, rectRadius: 0.06,
  });
  s.addText("Khác “advisory + quan sát”: cả hai cùng kiểm điều kiện triển khai (P).", {
    x: 0.95, y: 5.55, w: 11.4, h: 0.42,
    fontFace: BODY_FONT, fontSize: 14.5, color: BODY, margin: 0, valign: "middle",
  });
  s.addText("Fusion v1 có THÊM nguồn đối chiếu build (B) từ CPE + advisory + patch.", {
    x: 0.95, y: 5.97, w: 11.4, h: 0.42,
    fontFace: BODY_FONT, fontSize: 14.5, bold: true, color: ACCENT, margin: 0, valign: "middle",
  });

  footer(s, 5);

  s.addNotes(
`Ý chính: Fusion v1 gộp hai loại bằng chứng.

Bên trái là ba nguồn build — CPE, advisory, patch — dùng để trả lời câu hỏi 1: build này có nằm trong dải affected không (B).
Bên phải là bằng chứng HTTP, dùng để kiểm điều kiện triển khai (P): route còn không, module có bật không.
Kết luận chỉ ra Applicable khi B đúng và có ít nhất một đường P đúng; nếu có bằng chứng chặn thì Not Applicable; còn thiếu thì Unknown.
Điểm cần phân biệt: "advisory + quan sát" cũng kiểm P. Fusion v1 khác ở chỗ có THÊM nguồn đối chiếu build — đây là câu trả lời cho câu hỏi chuyển từ slide 4.

Nguồn: notes/fusion-design-2026-10-10.md; experiments/methods/methods.py; context/DECISIONS.md D-019.`
  );
}

// =====================================================================
// SLIDE 6 — Demo
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: WHITE };
  title(s, "Demo: một ca, sáu phương pháp", 30);

  s.addText("CVE-2024-10924  ·  Really Simple Security 9.1.1.1  ·  2FA tắt  ·  GT = Not Applicable (nhánh b)", {
    x: 0.7, y: 1.1, w: 11.9, h: 0.3,
    fontFace: BODY_FONT, fontSize: 13, color: BODY, margin: 0, valign: "middle",
  });
  s.addText("Đoán trước khi xem kết quả: cách nào sẽ nói “Applicable”?", {
    x: 0.7, y: 1.45, w: 11.9, h: 0.32,
    fontFace: BODY_FONT, fontSize: 14, bold: true, color: ACCENT, margin: 0, valign: "middle",
  });

  const rows = [
    [
      hdr("Phương pháp", "left"), hdr("Kết quả", "left"), hdr("GT", "center"), hdr("Vì sao", "left"),
    ],
    [
      { text: "CPE", options: { bold: true } },
      { text: "Applicable", options: { color: RED, bold: true } },
      { text: "sai", options: { color: RED, bold: true, align: "center" } },
      { text: "9.1.1.1 nằm trong dải CPE affected" },
    ],
    [
      { text: "Advisory", options: { bold: true } },
      { text: "Applicable", options: { color: RED, bold: true } },
      { text: "sai", options: { color: RED, bold: true, align: "center" } },
      { text: "bản tin nêu 9.1.1.1 là bản bị ảnh hưởng" },
    ],
    [
      { text: "Patch", options: { bold: true } },
      { text: "Applicable", options: { color: RED, bold: true } },
      { text: "sai", options: { color: RED, bold: true, align: "center" } },
      { text: "chưa có bản vá trong dải" },
    ],
    [
      { text: "Advisory + quan sát", options: { bold: true } },
      { text: "Not Applicable", options: { color: GREEN, bold: true } },
      { text: "đúng", options: { color: GREEN, bold: true, align: "center" } },
      { text: "route bắt buộc không khả dụng" },
    ],
    [
      { text: "Fusion v1", options: { bold: true, fill: { color: "FBF3E8" } } },
      { text: "Not Applicable", options: { color: GREEN, bold: true, fill: { color: "FBF3E8" } } },
      { text: "đúng", options: { color: GREEN, bold: true, align: "center", fill: { color: "FBF3E8" } } },
      { text: "build affected + path bị chặn", options: { fill: { color: "FBF3E8" } } },
    ],
    [
      { text: "Nuclei V12", options: { bold: true } },
      { text: "Unknown", options: { color: GRAY, bold: true } },
      { text: "—", options: { color: GRAY, align: "center" } },
      { text: "template không match" },
    ],
  ];

  s.addTable(rows, {
    x: 0.7, y: 2.0, w: 7.95,
    colW: [1.95, 1.72, 0.68, 3.6],
    rowH: [0.4, 0.56, 0.56, 0.56, 0.56, 0.56, 0.56],
    border: { type: "solid", color: LINE, pt: 0.75 },
    fontFace: BODY_FONT, fontSize: 12.5, color: BODY,
    valign: "middle", margin: 0.06, autoPage: false,
  });

  // evidence cards
  s.addShape(pres.ShapeType.roundRect, {
    x: 8.95, y: 2.0, w: 3.7, h: 1.15,
    fill: { color: SOFT }, line: { color: LINE, width: 1 }, rectRadius: 0.06,
  });
  s.addText("BẰNG CHỨNG 1 · VERSION", {
    x: 9.1, y: 2.08, w: 3.4, h: 0.22,
    fontFace: BODY_FONT, fontSize: 8.5, bold: true, color: ACCENT, charSpacing: 1.2, margin: 0, valign: "middle",
  });
  s.addText("Stable tag: 9.1.1.1", {
    x: 9.1, y: 2.32, w: 3.4, h: 0.32,
    fontFace: MONO, fontSize: 13.5, bold: true, color: INK, margin: 0, valign: "middle",
  });
  s.addText("readme plugin — độc lập với 2FA", {
    x: 9.1, y: 2.66, w: 3.4, h: 0.28,
    fontFace: BODY_FONT, fontSize: 10, color: MUTED, margin: 0, valign: "middle",
  });

  s.addShape(pres.ShapeType.roundRect, {
    x: 8.95, y: 3.3, w: 3.7, h: 1.35,
    fill: { color: SOFT }, line: { color: LINE, width: 1 }, rectRadius: 0.06,
  });
  s.addText("BẰNG CHỨNG 2 · ROUTE", {
    x: 9.1, y: 3.38, w: 3.4, h: 0.22,
    fontFace: BODY_FONT, fontSize: 8.5, bold: true, color: ACCENT, charSpacing: 1.2, margin: 0, valign: "middle",
  });
  s.addText("404  rest_no_route", {
    x: 9.1, y: 3.62, w: 3.4, h: 0.32,
    fontFace: MONO, fontSize: 13.5, bold: true, color: INK, margin: 0, valign: "middle",
  });
  s.addText("POST skip_onboarding → route không tồn tại", {
    x: 9.1, y: 3.96, w: 3.4, h: 0.55,
    fontFace: BODY_FONT, fontSize: 10, color: MUTED, margin: 0, valign: "top",
  });

  s.addText("Chạy lại trên capture đã lưu — không tấn công live.", {
    x: 8.95, y: 4.9, w: 3.75, h: 0.3,
    fontFace: BODY_FONT, fontSize: 11.5, bold: true, color: BODY, margin: 0, valign: "middle",
  });
  s.addText("Cấu hình server (login_protection_enabled=0) chỉ dùng để chấm GT.", {
    x: 8.95, y: 5.2, w: 3.75, h: 0.55,
    fontFace: BODY_FONT, fontSize: 10, color: MUTED, margin: 0, valign: "top",
  });

  s.addText("Nguồn: notes/ra-offline-10924-2fa-2026-11-06.md", {
    x: 0.7, y: 6.5, w: 7.9, h: 0.28,
    fontFace: BODY_FONT, fontSize: 9.5, color: MUTED, margin: 0, valign: "middle",
  });

  footer(s, 6);

  s.addNotes(
`Ý chính: cho mọi người đoán trước — cách nào sẽ nói Applicable?

Trước khi đọc bảng, hỏi giơ tay: ai nghĩ Applicable, ai nghĩ Not Applicable, ai nghĩ Unknown? Rồi mới đọc từng dòng.

Ca này: CVE-2024-10924, Really Simple Security 9.1.1.1, 2FA tắt. Ground truth là Not Applicable nhánh b, vì route bypass không tồn tại.
Ba cách chỉ nhìn build — CPE, advisory, patch — đều nói Applicable, tức báo nhầm. Hai cách có kiểm điều kiện — advisory + quan sát, Fusion v1 — nói đúng Not Applicable. Nuclei không match nên trả Unknown; đó là câu trả lời trung thực, không phải "an toàn".
Hai mẩu bằng chứng: readme ghi Stable tag 9.1.1.1, và response 404 rest_no_route khi POST vào route skip_onboarding.
Demo chạy lại trên capture đã lưu, offline, không tấn công live:
  python3 experiments/methods/harness.py load
Lệnh này chỉ kiểm hash input đóng băng, rất nhanh và an toàn; sau đó mở experiments/fusion-v2/baseline/baseline-v1-n65/predictions.json để xem 6 dự đoán của ca CVE-2024-10924__9_1_1_1_2fa_off. Nếu không chạy được lệnh, chiếu luôn bảng 6 dòng này làm backup tĩnh: CPE → Applicable (sai); Advisory → Applicable (sai); Patch → Applicable (sai); Advisory + quan sát → Not Applicable (đúng); Fusion v1 → Not Applicable (đúng); Nuclei V12 → Unknown.
Cấu hình server (login_protection_enabled=0) chỉ dùng để chấm ground truth, không phải input của scanner.

Nguồn: notes/ra-offline-10924-2fa-2026-11-06.md §1–§4; experiments/methods/captures-v2/CVE-2024-10924/8081-2fa-off-POST-skip_onboarding.txt; experiments/fusion-v2/baseline/baseline-v1-n65/predictions.json.`
  );
}

// =====================================================================
// SLIDE 7 — Kết quả benchmark
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: WHITE };
  title(s, "Kết quả trên 65 ca chấm điểm", 32);

  s.addText("32 CVE  ·  30 Applicable / 35 Not Applicable  ·  đóng băng af6beef6", {
    x: 0.7, y: 1.12, w: 8.2, h: 0.3,
    fontFace: BODY_FONT, fontSize: 12.5, color: MUTED, margin: 0, valign: "middle",
  });

  const rows = [
    [hdr("Phương pháp", "left"), hdr("Đúng dương", "center"), hdr("Báo nhầm", "center"), hdr("Unknown", "center")],
  ];
  const data = [
    ["CPE", "14", "3", "36"],
    ["Advisory", "13", "2", "38"],
    ["Patch", "14", "2", "37"],
    ["Advisory + quan sát", "8", "0", "44"],
    ["Fusion v1", "8", "0", "43"],
    ["Nuclei V12", "11", "0", "54"],
  ];
  data.forEach(([m, tp, fp, u]) => {
    const hi = m === "Fusion v1";
    const fill = hi ? { color: "FBF3E8" } : undefined;
    rows.push([
      { text: m, options: { bold: true, fill } },
      { text: tp, options: { bold: true, fontSize: 16, align: "center", color: INK, fill } },
      { text: fp, options: { bold: true, fontSize: 16, align: "center", color: fp === "0" ? GREEN : RED, fill } },
      { text: u, options: { bold: true, fontSize: 16, align: "center", color: GRAY, fill } },
    ]);
  });

  s.addTable(rows, {
    x: 0.7, y: 1.85, w: 8.1,
    colW: [3.2, 1.7, 1.5, 1.7],
    rowH: [0.48, 0.58, 0.58, 0.58, 0.58, 0.58, 0.58],
    border: { type: "solid", color: LINE, pt: 0.75 },
    fontFace: BODY_FONT, fontSize: 13.5, color: BODY,
    valign: "middle", margin: 0.07, autoPage: false,
  });

  s.addText("3 → 0", {
    x: 9.2, y: 1.8, w: 3.3, h: 0.55,
    fontFace: TITLE_FONT, fontSize: 28, bold: true, color: ACCENT, margin: 0, valign: "middle",
  });
  s.addText("báo nhầm, từ CPE-only đến Fusion v1", {
    x: 9.2, y: 2.32, w: 3.35, h: 0.3,
    fontFace: BODY_FONT, fontSize: 10.5, color: MUTED, margin: 0, valign: "middle",
  });

  s.addText("14 → 8", {
    x: 9.2, y: 2.95, w: 3.3, h: 0.55,
    fontFace: TITLE_FONT, fontSize: 28, bold: true, color: NAVY, margin: 0, valign: "middle",
  });
  s.addText("đúng dương; Unknown 36 → 43", {
    x: 9.2, y: 3.47, w: 3.35, h: 0.3,
    fontFace: BODY_FONT, fontSize: 10.5, color: MUTED, margin: 0, valign: "middle",
  });

  s.addText("Fusion v1 hơn advisory + quan sát đúng 1 ca loại trừ (TN 14 vs 13).", {
    x: 9.2, y: 4.15, w: 3.4, h: 0.95,
    fontFace: BODY_FONT, fontSize: 11.5, color: BODY, margin: 0, valign: "top",
  });

  s.addText("Bộ số lịch sử (D-068/D-069), giữ riêng khỏi lượt benchmark qua ingress đang chuẩn bị.", {
    x: 0.7, y: 6.25, w: 11.9, h: 0.32,
    fontFace: BODY_FONT, fontSize: 10.5, color: MUTED, margin: 0, valign: "middle",
  });

  footer(s, 7);

  s.addNotes(
`Ý chính: bảng này là kết quả trên 65 ca chấm điểm, 32 CVE, đóng băng af6beef6.

Đọc theo ba cột: phát hiện đúng dương, báo nhầm, và Unknown. Unknown ở đây là tổng U_A + U_N.
Ba cách chỉ nhìn build có đúng dương cao nhất — 13 đến 14 ca — nhưng có 2 đến 3 báo nhầm. Nhóm cẩn thận hơn — advisory + quan sát và Fusion v1 — không báo nhầm, nhưng chỉ đúng 8 ca và Unknown tăng lên 43–44.
Fusion v1 so với advisory + quan sát: loại trừ đúng thêm 1 ca, giữ nguyên 8 dương, Unknown giảm từ 44 xuống 43. Đây là mức đóng góp rất nhỏ, phải nói đúng như vậy.
Nuclei V12 đúng 11 ca, không báo nhầm, nhưng Unknown tới 54 — vì template không match thì nó không kết luận.
Lưu ý: đây là bộ số lịch sử, giữ riêng khỏi lượt benchmark qua ingress mới đang chuẩn bị; không trộn hai bộ.

Nhìn bảng, cách càng cẩn thận thì báo nhầm càng ít nhưng Unknown càng nhiều. Câu hỏi tiếp theo: làm sao để chủ động lấp những ca Unknown đó mà không báo nhầm?`
  );
}

// =====================================================================
// SLIDE 8 — Ưu điểm & giới hạn
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: WHITE };
  title(s, "Ưu điểm và giới hạn — theo loại bằng chứng", 30);

  const rows = [
    [hdr("Phương pháp", "left"), hdr("Ưu điểm", "left"), hdr("Giới hạn", "left")],
    [
      { text: "CPE", options: { bold: true } },
      { text: "Rẻ, nhanh, phủ rộng" },
      { text: "Nhầm “affected” thành “applicable”" },
    ],
    [
      { text: "Advisory", options: { bold: true } },
      { text: "Sát mô tả lỗi, có ngữ cảnh" },
      { text: "Dải affected không đều; thiếu điều kiện" },
    ],
    [
      { text: "Patch", options: { bold: true } },
      { text: "Biết bản nào đã vá" },
      { text: "Không thấy backport; bản chạy có thể khác" },
    ],
    [
      { text: "Advisory + quan sát", options: { bold: true } },
      { text: "Kiểm điều kiện thật qua HTTP" },
      { text: "Chỉ thấy những gì HTTP để lộ" },
    ],
    [
      { text: "Fusion v1", options: { bold: true, fill: { color: "FBF3E8" } } },
      { text: "Thêm 1 loại trừ đúng; 8 dương; 0 báo nhầm", options: { fill: { color: "FBF3E8" } } },
      { text: "43 Unknown; áp luật lên bằng chứng đã thu, chưa chọn phép kiểm tiếp", options: { fill: { color: "FBF3E8" } } },
    ],
    [
      { text: "Nuclei", options: { bold: true } },
      { text: "Xác nhận impact khi template khớp" },
      { text: "Không match = Unknown; chỉ kết luận 11/65" },
    ],
  ];

  s.addTable(rows, {
    x: 0.7, y: 1.6, w: 11.9,
    colW: [2.45, 4.2, 5.25],
    rowH: [0.48, 0.76, 0.76, 0.76, 0.76, 0.76, 0.76],
    border: { type: "solid", color: LINE, pt: 0.75 },
    fontFace: BODY_FONT, fontSize: 13, color: BODY,
    valign: "middle", margin: 0.08, autoPage: false,
  });

  footer(s, 8);

  s.addNotes(
`Ý chính: mỗi phương pháp giỏi ở loại bằng chứng nó dùng, và yếu đúng ở chỗ nó không thấy.

CPE, advisory, patch đều rẻ và nhanh, nhưng bản chất là so build — nên dễ nhầm "affected" thành "applicable". Patch còn không thấy được backport: header hay version có thể che bản đã vá.
Advisory + quan sát kiểm được điều kiện thật, nhưng chỉ thấy những gì HTTP để lộ. Cái gì nằm sau đăng nhập thì Unknown.
Fusion v1 thêm một loại trừ đúng và giữ 0 báo nhầm, nhưng giới hạn chính là nó chỉ áp luật lên bằng chứng đã thu — chưa có vòng chủ động chọn phép kiểm tiếp theo khi thiếu dữ kiện quyết định.
Nuclei xác nhận impact rất tốt khi template khớp, nhưng phủ template thấp: chỉ kết luận được 11/65 ca, và không match thì phải Unknown.
Đây là lý do v2 không phải "thêm tool", mà là "chọn đúng phép kiểm còn thiếu".

Nguồn: experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json; reviews/Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md.`
  );
}

// =====================================================================
// SLIDE 9 — Fusion v2
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: WHITE };
  title(s, "Fusion v2: chủ động chọn phép kiểm còn thiếu", 29);
  tag(s, "HƯỚNG ĐỀ XUẤT");

  const y = 1.55, h = 0.8;
  block(s, { x: 0.7, y, w: 2.2, h, text: "Website + mã CVE", size: 12.5, line: INK });
  block(s, { x: 3.35, y, w: 2.0, h, text: "Coordinator", size: 13, line: NAVY });
  block(s, { x: 5.8, y, w: 2.3, h, text: "Thu bằng chứng", sub: "Recon + Nuclei (template pin)", size: 12.5, subSize: 9, line: NAVY });
  block(s, { x: 8.55, y, w: 1.8, h, text: "Verifier", size: 13, line: NAVY });
  block(s, { x: 10.8, y, w: 1.85, h, text: "Kho bằng chứng", size: 12, line: NAVY });

  arrow(s, 2.9, y + 0.4, 3.35, y + 0.4);
  arrow(s, 5.35, y + 0.4, 5.8, y + 0.4);
  arrow(s, 8.1, y + 0.4, 8.55, y + 0.4);
  arrow(s, 10.35, y + 0.4, 10.8, y + 0.4);

  // store -> decision
  arrow(s, 11.72, 2.35, 11.72, 3.25);
  s.addText("kết quả", {
    x: 11.8, y: 2.55, w: 0.9, h: 0.24,
    fontFace: BODY_FONT, fontSize: 8.5, color: MUTED, margin: 0, valign: "middle",
  });

  block(s, {
    x: 6.6, y: 3.25, w: 6.05, h: 0.75,
    text: "Coordinator: đủ căn cứ chưa?", size: 13, line: ACCENT,
  });

  // decision -> missing branch
  arrow(s, 6.6, 3.62, 5.6, 3.62);
  block(s, {
    x: 3.05, y: 3.25, w: 2.55, h: 0.75,
    text: "Còn thiếu → specialist / kiểm lại", size: 11, line: ACCENT, color: ACCENT,
  });
  // loop back to evidence collection
  arrow(s, 4.3, 3.25, 6.9, 2.3);

  s.addText("Vòng lặp dừng khi đã đủ căn cứ, hoặc khi hết phép kiểm hữu ích trong phạm vi.", {
    x: 3.05, y: 4.12, w: 3.45, h: 0.6,
    fontFace: BODY_FONT, fontSize: 10.5, color: MUTED, margin: 0, valign: "top",
  });

  // decision -> verdict
  arrow(s, 9.62, 4.0, 9.62, 4.85);
  block(s, {
    x: 6.6, y: 4.85, w: 6.05, h: 0.95,
    text: "Đủ → Verdict", sub: "Applicable / Not Applicable / Unknown + lý do + bằng chứng", size: 13, subSize: 9.5, line: INK, fill: INK, color: WHITE, subColor: "C7D2DF",
  });

  s.addText("Unknown ghi rõ phần còn thiếu.  Thiếu template → đề xuất template ứng viên → kiểm duyệt trước khi chạy.", {
    x: 0.7, y: 6.1, w: 11.95, h: 0.4,
    fontFace: BODY_FONT, fontSize: 12, color: BODY, margin: 0, valign: "middle",
  });

  footer(s, 9);

  s.addNotes(
`Ý chính: Fusion v2 là hướng đề xuất, chưa phải kết quả của buổi này — demo chính vẫn là slide 6.

Luồng: website + mã CVE vào coordinator. Coordinator mở hai nhánh: recon thu hồ sơ website, và nhánh Nuclei dùng template đã pin nếu có.
Kết quả về đâu được verifier kiểm ngay, rồi vào kho bằng chứng. Coordinator nhìn kho và tự hỏi: còn thiếu bằng chứng gì để chốt? Nếu còn phép kiểm hữu ích thì gọi specialist hoặc kiểm lại; nếu đủ thì ra verdict.
Verdict vẫn ba giá trị, kèm lý do và bằng chứng; Unknown bắt buộc ghi rõ phần còn thiếu.
Nhánh thiếu template: đề xuất template ứng viên, nhưng phải kiểm duyệt trước khi chạy — LLM không được tự cấp quyền chạy.
Trạng thái: D-075 là đề xuất; đã có lệnh assess chạy vòng coordinator, nhưng chưa benchmark v2 trên toàn bộ cohort.

Nguồn: methodology/fusion-v2-agentic-flow-2026-11-06.md §1–§4, §7.`
  );
}

// =====================================================================
// SLIDE 10 — Kết
// =====================================================================
{
  const s = pres.addSlide();
  s.background = { color: INK };

  s.addText("Đã làm được gì", {
    x: 0.7, y: 0.46, w: 8, h: 0.72,
    fontFace: TITLE_FONT, fontSize: 34, bold: true, color: WHITE, margin: 0, valign: "middle",
  });

  const rows = [
    ["70 ca lab  ·  32 CVE", "65 ca vào mẫu số chấm điểm; ground truth độc lập"],
    ["6 phương pháp", "5 baseline + Fusion v1, cùng bộ ca và cùng metric"],
    ["8 đúng  ·  0 báo nhầm  ·  43 Unknown", "Fusion v1: nhóm cẩn thận giữ 0 báo nhầm, Unknown còn cao"],
  ];
  rows.forEach(([big, small], i) => {
    const y = 1.5 + i * 1.05;
    s.addText(big, {
      x: 0.8, y, w: 11.6, h: 0.5,
      fontFace: TITLE_FONT, fontSize: 25, bold: true, color: WHITE, margin: 0, valign: "middle",
    });
    s.addText(small, {
      x: 0.8, y: y + 0.48, w: 11.6, h: 0.3,
      fontFace: BODY_FONT, fontSize: 11.5, color: "9FB0C2", margin: 0, valign: "middle",
    });
  });

  s.addText("CÂU HỎI NGHIÊN CỨU CỦA V2", {
    x: 0.8, y: 4.75, w: 8, h: 0.28,
    fontFace: BODY_FONT, fontSize: 9.5, bold: true, color: ACCENT_L, charSpacing: 1.4, margin: 0, valign: "middle",
  });
  s.addText("Nếu hệ thống chủ động chọn phép kiểm theo bằng chứng còn thiếu, nó giải quyết thêm được bao nhiêu ca — và có giữ được mức báo nhầm thấp không?", {
    x: 0.8, y: 5.1, w: 11.5, h: 1.4,
    fontFace: TITLE_FONT, fontSize: 20, italic: true, color: "DCE4EE",
    lineSpacingMultiple: 1.05, margin: 0, valign: "top",
  });

  footer(s, 10, true);

  s.addNotes(
`Ý chính: chốt lại ba việc đã làm được.

Một, bộ ca lab: 70 ca, 32 CVE, có ground truth độc lập; 65 ca vào mẫu số.
Hai, sáu phương pháp: năm baseline và Fusion v1, chạy trên cùng bộ ca và cùng metric.
Ba, kết quả đối chiếu: nhóm cẩn thận giữ được 0 báo nhầm nhưng Unknown còn cao; Fusion v1 chỉ hơn advisory + quan sát đúng 1 ca loại trừ.
Câu hỏi để lại — cũng là RQ của v2: nếu hệ thống chủ động chọn phép kiểm theo bằng chứng còn thiếu, nó giải quyết thêm được bao nhiêu ca và có giữ được mức báo nhầm thấp không?
Mời mọi người thảo luận, đặc biệt về chỗ đánh đổi recall–Unknown.

Nguồn: context/HANDOFF-NEXT-PHASE-2026-11-07.md §0–§3; experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json.`
  );
}

// ---------- write ----------
pres.writeFile({ fileName: "outputs/slides/2026-11-07-seminar-lab/rq-c1-seminar-2026-11-07.pptx" })
  .then((f) => console.log("WROTE " + f))
  .catch((e) => { console.error(e); process.exit(1); });

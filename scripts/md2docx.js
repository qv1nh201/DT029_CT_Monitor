// Chuyển docs/bao_cao.md sang .docx theo cách trình bày của báo cáo cuối kỳ mẫu
// (bìa có khung đôi và logo, lời cảm ơn, lời cam đoan, bảng kế hoạch, mục lục, mục lục bảng,
// mục lục hình, "CHƯƠNG N:", chữ 13 pt, chú thích Hình/Bảng đánh số tự động, chân trang "Trang N").
// Dùng: node md2docx.js <file.md> <out.docx>
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, AlignmentType, Table, TableRow, TableCell, WidthType,
  ShadingType, BorderStyle, ImageRun, TableOfContents, Footer, PageNumber, LevelFormat, HeadingLevel,
  SequentialIdentifier, PageBorderDisplay, PageBorderOffsetFrom, VerticalAlign,
} = require("docx");

const [, , mdPath, outPath] = process.argv;
const mdDir = path.dirname(mdPath);
const lines = fs.readFileSync(mdPath, "utf8").split(/\r?\n/);

// ---- thông số lấy từ file mẫu ----
const FONT = "Times New Roman";
const MONO = "Consolas";
const BODY = 26;        // 13 pt
const TABLE_SIZE = 22;  // 11 pt
const PAGE = { width: 11906, height: 16838 }; // A4
const MARGIN = { top: 1418, right: 851, bottom: 1134, left: 1701 }; // 2,5 / 1,5 / 2 / 3 cm như mẫu
const CONTENT_W = PAGE.width - MARGIN.left - MARGIN.right;
const IND_H3 = 720;     // tiêu đề cấp 3 thụt 1,27 cm
const IND_BODY = 1440;  // đoạn văn thụt 2,54 cm như mẫu
const BODY_W = CONTENT_W - IND_BODY;
const CAPTION_COLOR = "1F497D";

const upper = (s) => s.toLocaleUpperCase("vi-VN");

function inline(text, base = {}) {
  const runs = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) runs.push(new TextRun({ text: text.slice(last, m.index), ...base }));
    const t = m[0];
    if (t.startsWith("**")) runs.push(...inline(t.slice(2, -2), { ...base, bold: true }));
    else if (t.startsWith("`")) runs.push(new TextRun({ text: t.slice(1, -1), ...base, font: MONO, size: (base.size || BODY) - 3 }));
    else runs.push(...inline(t.slice(1, -1), { ...base, italics: true }));
    last = m.index + t.length;
  }
  if (last < text.length) runs.push(new TextRun({ text: text.slice(last), ...base }));
  return runs;
}

function pngSize(file) {
  const b = fs.readFileSync(file);
  return { w: b.readUInt32BE(16), h: b.readUInt32BE(20), data: b };
}

function splitRow(line) {
  return line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
}

function makeTable(rows, { width = BODY_W, indent = IND_BODY, size = TABLE_SIZE } = {}) {
  const header = rows[0];
  const body = rows.slice(2);
  const n = header.length;
  const lens = Array(n).fill(4);
  for (const r of [header, ...body]) r.forEach((c, i) => { lens[i] = Math.max(lens[i], Math.min(c.length, 60)); });
  const total = lens.reduce((a, b) => a + b, 0);
  let widths = lens.map((l) => Math.max(900, Math.round((l / total) * width)));
  const scale = width / widths.reduce((a, b) => a + b, 0);
  widths = widths.map((w) => Math.floor(w * scale));
  widths[n - 1] += width - widths.reduce((a, b) => a + b, 0);
  const border = { style: BorderStyle.SINGLE, size: 4, color: "000000" };
  const borders = { top: border, bottom: border, left: border, right: border };
  const mk = (cells, isHead) => new TableRow({
    tableHeader: isHead,
    cantSplit: true,
    children: cells.map((c, i) => new TableCell({
      width: { size: widths[i], type: WidthType.DXA },
      borders,
      verticalAlign: VerticalAlign.CENTER,
      margins: { top: 60, bottom: 60, left: 100, right: 100 },
      children: [new Paragraph({ spacing: { before: 0, after: 0, line: 240 },
        children: inline(c, { size, bold: isHead || undefined }) })],
    })),
  });
  return new Table({ width: { size: width, type: WidthType.DXA }, columnWidths: widths,
    indent: indent ? { size: indent, type: WidthType.DXA } : undefined,
    rows: [mk(header, true), ...body.map((r) => { while (r.length < n) r.push(""); return mk(r.slice(0, n), false); })] });
}

// Chú thích kiểu Word: "Hình {SEQ Hình}. nội dung", style Caption, để Word dựng được mục lục hình/bảng
const seq = { "Hình": 0, "Bảng": 0 };
function caption(label, num, text) {
  seq[label] += 1;
  if (String(seq[label]) !== num) console.warn(`Cảnh báo: ${label} ${num} trong md nhưng thứ tự thực tế là ${seq[label]}`);
  return new Paragraph({ style: "Caption", alignment: AlignmentType.CENTER, indent: { left: IND_BODY },
    spacing: { before: 60, after: 240 },
    children: [new TextRun(label + " "), new SequentialIdentifier(label), ...inline(". " + text)] });
}

function frontTitle(text) {
  return new Paragraph({ alignment: AlignmentType.CENTER, pageBreakBefore: true, spacing: { before: 240, after: 360 },
    children: [new TextRun({ text: upper(text), bold: true, size: 30 })] });
}

function tocTitle(text, first) {
  return new Paragraph({ alignment: AlignmentType.CENTER, pageBreakBefore: !first, spacing: { after: 240 },
    children: [new TextRun({ text, bold: true, size: 32 })] });
}

// ---- trang bìa ----
const meta = {};
let title = "";

function coverPage(breakBefore) {
  const v = (k) => (meta[k] || "").replace(/\*/g, "");
  const out = [];
  const c = (text, size, opts = {}) => out.push(new Paragraph({ alignment: AlignmentType.CENTER,
    spacing: { before: opts.before || 0, after: opts.after || 0, line: opts.line || 240 },
    pageBreakBefore: opts.pageBreakBefore,
    children: [new TextRun({ text, bold: true, size })] }));
  c(upper(v("Trường")), 28, { before: 240, pageBreakBefore: breakBefore });
  c(upper(v("Khoa")), 26, { before: 60 });
  const logo = path.join(mdDir, "figures", "logo_truong.png");
  if (fs.existsSync(logo)) {
    out.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 480, after: 480 },
      children: [new ImageRun({ type: "png", data: fs.readFileSync(logo), transformation: { width: 130, height: 130 } })] }));
  }
  c(upper(v("Loại báo cáo")), 28);
  c(upper(v("Môn học")), 28, { before: 120 });
  c(upper(title), 34, { before: 1100, line: 360 });
  if (v("Mã đề tài")) c("Mã đề tài: " + v("Mã đề tài"), 26, { before: 200 });
  const info = ["Giảng viên hướng dẫn", "Sinh viên thực hiện", "Mã số sinh viên", "Lớp", "Khóa"].filter((k) => k in meta);
  const none = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" };
  const nb = { top: none, bottom: none, left: none, right: none };
  out.push(new Paragraph({ spacing: { before: 900 }, children: [] }));
  if (info.length) out.push(new Table({ width: { size: 6000, type: WidthType.DXA }, columnWidths: [2700, 3300],
    indent: { size: 2300, type: WidthType.DXA },
    borders: { top: none, bottom: none, left: none, right: none, insideHorizontal: none, insideVertical: none },
    rows: info.map((k) => new TableRow({ children: [
      new TableCell({ borders: nb, width: { size: 2700, type: WidthType.DXA },
        children: [new Paragraph({ spacing: { after: 80 }, children: [new TextRun({ text: k + ":", size: 24 })] })] }),
      new TableCell({ borders: nb, width: { size: 3300, type: WidthType.DXA },
        children: [new Paragraph({ spacing: { after: 80 }, children: [new TextRun({ text: v(k), size: 26, bold: true })] })] }),
    ] })) }));
  c(v("Nơi và thời gian"), 26, { before: 1500 });
  return out;
}

// ---- duyệt markdown ----
const front = [];
const body = [];
let out = front;
let phase = "cover"; // cover -> front -> body
let firstChapter = true;
let pendingTableCaption = null;
const indentBody = () => (phase === "body" ? IND_BODY : 0);
let i = 0;

function headingText(raw) {
  let m = raw.match(/^(\d+)\. (.*)$/);
  if (m) return meta["Đánh số chương"] === "số" ? `${m[1]}. ${upper(m[2])}` : `CHƯƠNG ${m[1]}: ${upper(m[2])}`;
  m = raw.match(/^Phụ lục ([A-Z])\. (.*)$/);
  if (m) return `PHỤ LỤC ${m[1]}: ${upper(m[2])}`;
  return upper(raw);
}

while (i < lines.length) {
  const line = lines[i];
  if (!line.trim() || line.trim() === "---") { i++; continue; }
  if (line.startsWith("> ")) { i++; continue; } // ghi chú nội bộ, không đưa vào Word

  if (line.startsWith("# ")) { title = line.slice(2).trim(); i++; continue; }

  if (phase === "cover" && line.startsWith("|")) {
    while (i < lines.length && lines[i].startsWith("|")) {
      const [k, v] = splitRow(lines[i++]);
      if (k && !/^-+$/.test(k) && k !== "Mục") meta[k] = v;
    }
    continue;
  }

  if (line.startsWith("## ")) {
    const raw = line.slice(3).trim();
    if (phase === "cover") {
      out.push(...coverPage(false), ...coverPage(true));
      phase = "front";
    }
    if (phase === "front" && /^\d+\. /.test(raw)) {
      out.push(tocTitle("Mục Lục", false));
      out.push(new TableOfContents("Mục lục", { hyperlink: true, headingStyleRange: "1-3", hideTabAndPageNumbersInWebView: true, useAppliedParagraphOutlineLevel: true }));
      // chỉ tạo mục lục bảng/hình khi tài liệu có chú thích loại đó
      if (lines.some((l) => /^\*\*Bảng \d+\. /.test(l))) {
        out.push(tocTitle("Mục Lục Bảng", false));
        out.push(new TableOfContents("Mục lục bảng", { hyperlink: true, captionLabelIncludingNumbers: "Bảng", hideTabAndPageNumbersInWebView: true }));
      }
      if (lines.some((l) => /^\*Hình \d+\. /.test(l))) {
        out.push(tocTitle("Mục Lục Hình", false));
        out.push(new TableOfContents("Mục lục hình", { hyperlink: true, captionLabelIncludingNumbers: "Hình", hideTabAndPageNumbersInWebView: true }));
      }
      phase = "body";
      out = body;
    }
    if (phase === "front") {
      out.push(frontTitle(raw));
    } else {
      out.push(new Paragraph({ heading: HeadingLevel.HEADING_1, pageBreakBefore: !firstChapter,
        children: [new TextRun(headingText(raw))] }));
      firstChapter = false;
    }
    i++; continue;
  }
  if (line.startsWith("#### ")) {
    const m = line.slice(5).trim().match(/^([\d.]+) (.*)$/);
    out.push(new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(m ? `${m[1]}. ${m[2]}` : line.slice(5).trim())] }));
    i++; continue;
  }
  if (line.startsWith("### ")) {
    const m = line.slice(4).trim().match(/^([\d.]+) (.*)$/);
    out.push(new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(m ? `${m[1]}. ${m[2]}` : line.slice(4).trim())] }));
    i++; continue;
  }

  if (line.startsWith("```")) {
    i++;
    const code = [];
    while (i < lines.length && !lines[i].startsWith("```")) code.push(lines[i++]);
    i++;
    code.forEach((c, k) => out.push(new Paragraph({
      indent: { left: indentBody() },
      spacing: { before: k === 0 ? 120 : 0, after: k === code.length - 1 ? 160 : 0, line: 240 },
      shading: { type: ShadingType.CLEAR, fill: "F4F4F4", color: "auto" },
      keepLines: true, keepNext: k < code.length - 1,
      children: [new TextRun({ text: c || " ", font: MONO, size: 17 })],
    })));
    continue;
  }

  if (line.startsWith("|")) {
    const rows = [];
    while (i < lines.length && lines[i].startsWith("|")) rows.push(splitRow(lines[i++]));
    if (phase === "front") out.push(makeTable(rows, { width: CONTENT_W, indent: 0, size: 24 }));
    else out.push(makeTable(rows));
    if (pendingTableCaption) { out.push(caption("Bảng", ...pendingTableCaption)); pendingTableCaption = null; }
    else out.push(new Paragraph({ spacing: { before: 0, after: 120 }, children: [] }));
    continue;
  }

  const img = line.match(/^!\[[^\]]*\]\(([^)]+)\)\s*$/);
  if (img) {
    const { w, h, data } = pngSize(path.join(mdDir, img[1]));
    const maxW = Math.floor(BODY_W / 15); // twip -> px (96 dpi)
    const width = Math.min(maxW, w), height = Math.round((h * width) / w);
    out.push(new Paragraph({ alignment: AlignmentType.CENTER, indent: { left: indentBody() }, keepNext: true,
      spacing: { before: 120, after: 60 },
      children: [new ImageRun({ type: "png", data, transformation: { width, height } })] }));
    i++; continue;
  }

  let m = line.match(/^\*Hình (\d+)\. (.*)\*\s*$/);
  if (m) { out.push(caption("Hình", m[1], m[2])); i++; continue; }

  m = line.match(/^\*\*Bảng (\d+)\. (.*)\*\*\s*$/);
  if (m) { pendingTableCaption = [m[1], m[2]]; i++; continue; }

  m = line.match(/^<div align="right">(.*)<\/div>\s*$/);
  if (m) {
    out.push(new Paragraph({ indent: { left: 5670 }, alignment: AlignmentType.CENTER, spacing: { before: 120, after: 0 },
      children: inline(m[1]) }));
    i++; continue;
  }

  if (/^- /.test(line)) {
    while (i < lines.length && /^- /.test(lines[i])) {
      out.push(new Paragraph({ children: inline(lines[i].slice(2)), alignment: AlignmentType.JUSTIFIED,
        numbering: { reference: phase === "body" ? "bullets" : "bullets-front", level: 0 }, spacing: { after: 60 } }));
      i++;
    }
    continue;
  }

  const num = line.match(/^(\d+)\. (.*)$/);
  if (num) {
    const left = indentBody() + 720;
    out.push(new Paragraph({ children: [new TextRun({ text: num[1] + ".\t" }), ...inline(num[2])],
      alignment: AlignmentType.JUSTIFIED, indent: { left, hanging: 360 },
      tabStops: [{ type: "left", position: left }], spacing: { after: 60 } }));
    i++; continue;
  }

  // phương án trắc nghiệm "A. ..." đến "D. ...": lùi lề, không giãn dòng
  const opt = line.match(/^([A-D])\. (.*)$/);
  if (opt) {
    out.push(new Paragraph({ children: inline(line.trim()), alignment: AlignmentType.LEFT,
      indent: { left: indentBody() + 360 }, spacing: { after: 40 } }));
    i++; continue;
  }

  // tài liệu tham khảo "[n] ..." căn trái để URL và DOI dài không làm giãn chữ
  const isRef = /^\[\d+\] /.test(line);
  out.push(new Paragraph({ children: inline(line.trim()), alignment: isRef ? AlignmentType.LEFT : AlignmentType.JUSTIFIED,
    indent: { left: indentBody() } }));
  i++;
}

const bullet = (left) => ({ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
  style: { paragraph: { indent: { left, hanging: 360 } } } });
const pageProps = { size: PAGE, margin: { ...MARGIN, header: 709, footer: 567 } };
const dbl = { style: BorderStyle.DOUBLE, size: 4, space: 24, color: "auto" };

const doc = new Document({
  creator: "DT029",
  title,
  styles: {
    default: { document: { run: { font: FONT, size: BODY }, paragraph: { spacing: { after: 100, line: 240 } } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: BODY, bold: true, color: "000000" },
        paragraph: { alignment: AlignmentType.CENTER, spacing: { before: 240, after: 240 }, keepNext: true, keepLines: true, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: BODY, bold: true, color: "000000" },
        paragraph: { spacing: { before: 200, after: 100 }, keepNext: true, keepLines: true, outlineLevel: 1 } },
      { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: BODY, bold: true, color: "000000" },
        paragraph: { indent: { left: IND_H3 }, spacing: { before: 160, after: 100 }, keepNext: true, keepLines: true, outlineLevel: 2 } },
      { id: "Caption", name: "caption", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: BODY, italics: true, color: CAPTION_COLOR } },
      { id: "TOC1", name: "toc 1", basedOn: "Normal", next: "Normal",
        run: { font: FONT, size: BODY, bold: true }, paragraph: { spacing: { before: 60, after: 60 } } },
      { id: "TOC2", name: "toc 2", basedOn: "Normal", next: "Normal",
        run: { font: FONT, size: BODY }, paragraph: { indent: { left: 260 }, spacing: { after: 60 } } },
      { id: "TOC3", name: "toc 3", basedOn: "Normal", next: "Normal",
        run: { font: FONT, size: BODY }, paragraph: { indent: { left: 520 }, spacing: { after: 60 } } },
      { id: "TableofFigures", name: "table of figures", basedOn: "Normal", next: "Normal",
        run: { font: FONT, size: BODY }, paragraph: { spacing: { after: 60 } } },
    ],
  },
  numbering: { config: [
    { reference: "bullets", levels: [bullet(IND_BODY + 720)] },
    { reference: "bullets-front", levels: [bullet(720)] },
  ] },
  features: { updateFields: true },
  sections: [
    { // bìa, lời cảm ơn, lời cam đoan, tóm tắt, kế hoạch, các mục lục: không đánh số trang
      properties: { page: { ...pageProps, borders: {
        pageBorders: { display: PageBorderDisplay.FIRST_PAGE, offsetFrom: PageBorderOffsetFrom.PAGE },
        pageBorderTop: dbl, pageBorderBottom: dbl, pageBorderLeft: dbl, pageBorderRight: dbl } } },
      children: front,
    },
    { // nội dung chính: chân trang "Trang N", bắt đầu từ 1
      properties: { page: { ...pageProps, pageNumbers: { start: 1 } } },
      footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.RIGHT,
        children: [new TextRun({ text: "Trang ", size: 22 }), new TextRun({ children: [PageNumber.CURRENT], size: 22 })] })] }) },
      children: body,
    },
  ],
});

Packer.toBuffer(doc).then((buf) => {
  fs.writeFileSync(outPath, buf);
  console.log("Đã ghi", outPath, "| bìa và phần đầu:", front.length, "khối | nội dung:", body.length, "khối | Hình:", seq["Hình"], "| Bảng có chú thích:", seq["Bảng"]);
});

# Rà soát phiếu giao nhiệm vụ đồ án tốt nghiệp

Ngày rà soát: 25/10/2026. Nguồn: `research/phieu-giao-nhiem-vu/Book1.xlsx`, sheet `Cử nhân`; đối chiếu sheet `Cử nhân (Ví dụ)` và trạng thái dự án/decisions mới nhất, đặc biệt D-040/D-041. Đây là rà soát, không chỉnh sửa workbook, không chốt thay GVHD phạm vi hay lịch học kỳ.

Bản được rà soát đầy đủ: lưu lúc 19:58:38 ngày 25/10/2026, 29.501 byte, SHA256 `ae6dc8a7b449feb87e442a65d2d1a667c39522b0703864ebc5c035326d4eb8f1`. Bản đầu đọc lúc bắt đầu lượt rà còn thông tin mẫu; bản lưu mới đã có thông tin sinh viên/GVHD. Kết luận dưới đây dùng bản lưu mới. Bản sao phục vụ đọc và các hình kiểm tra nằm dưới `tmp/phieu-review-2026-10-25/`, không phải bản nộp.

## 1. Kết luận

Tên đề tài, các nhóm mục tiêu và năm giai đoạn công việc phù hợp với đồ án. Không cần đổi hướng để hoàn thiện phiếu. Tuy nhiên, nên sửa ngày thực hiện, kiểm tra số điện thoại, sửa nghĩa thuật ngữ và giảm những khẳng định quá rộng trước khi nộp. Một số cách diễn đạt mang tính tài liệu triển khai nội bộ nên viết lại cho GVHD đọc dễ hơn.

Các vùng mục tiêu và kế hoạch hiển thị đầy đủ trong hình xem trước, không thấy lỗi cắt nội dung ở các vùng đã rà. Đây là kiểm tra hình hiển thị bằng Artifact Tool, chưa xác nhận ngắt trang của bản in/PDF từ Excel. Không xuất lại hay lưu workbook; kiểm tra cuối cho thấy hash nguồn không đổi so với bản đã rà.

## 2. Các điểm cần chỉnh

| Vị trí | Vấn đề | Cách xử lý |
|---|---|---|
| D15, I15; đối chiếu A44 và các khoảng tuần | D15 là ngày Excel 46366, tức **10/12/2026**, định dạng `mm-dd-yy`; I15 là chuỗi **30/12/2026**. Khoảng thời gian chỉ 20 ngày, không khớp kế hoạch tới tuần 17. Cách hiển thị tháng/ngày có thể gây nhầm với 12/10. | Xác định ngày thực hiện đúng theo lịch của sinh viên/GVHD; lưu cả hai ô dưới dạng ngày và hiển thị `dd/mm/yyyy`. Không tự suy ra ngày bắt đầu. Ngay cả nếu ý định là 12/10 thì tới 30/12 cũng chỉ khoảng 11 tuần, cần rà lại tính nhất quán. |
| C10 | Số điện thoại đang được lưu dạng số và hiển thị 9 chữ số; có khả năng đã mất số 0 đầu. | Kiểm tra số đúng, lưu dạng Text để giữ số 0 đầu. Không tự thay số liên lạc. |
| A26 | `exploitable (đã khai thác)` sai nghĩa. | `exploitable` = có khả năng khai thác; khai thác thành công là một quan sát riêng. Có thể viết trực tiếp ba nội dung: phiên bản bị ảnh hưởng; điều kiện áp dụng CVE; bằng chứng khai thác thành công. |
| A40 | Khẳng định chung các công cụ phổ biến thường chỉ khớp phiên bản và gây nhiều cảnh báo sai/bỏ sót chưa có khảo sát đủ rộng hỗ trợ trong phiếu. “Ưu tiên vá” dễ bị hiểu thành một chức năng xếp hạng mà đồ án phải xây dựng. | Trình bày vấn đề ở mức “đối chiếu phiên bản chưa đủ để xác định điều kiện áp dụng”; diễn đạt giảm cảnh báo sai là mục tiêu cần đánh giá. Dùng “hỗ trợ kiểm tra và xử lý lỗ hổng” nếu chưa thiết kế phương pháp xếp hạng ưu tiên vá. |

Về thuật ngữ, tài liệu FIRST mô tả Exploitability như khả năng/các điều kiện kỹ thuật để khai thác, tách khỏi hậu quả của một lần khai thác thành công: [CVSS v3.1 Specification, §1.1](https://www.first.org/cvss/v3.1/specification-document). Nguồn này chỉ hỗ trợ phân biệt từ ngữ, không thay thế định nghĩa applicability của dự án.

## 3. Những điểm nên biên tập, không phải yêu cầu đổi phương pháp

- **Tên đề tài A17:** có thể giữ. Cách viết tự nhiên hơn là “Đánh giá khả năng áp dụng CVE đối với hệ thống web dựa trên hợp nhất bằng chứng từ nhiều nguồn”.
- **A26/A30/A34/A57/A62:** giữ tên công nghệ, phương pháp, nhãn và metrics; thay các từ triển khai như `harness`, `fixture`, `mapping`, `B/P_i`, `protocol ground truth` bằng chức năng thực tế. Những ký hiệu này không cần thiết trong phiếu giao nhiệm vụ.
- **A36/A62 — số lượng CVE:** đây là sản phẩm/nhiệm vụ kỳ vọng, nên mục tiêu hoàn tất 32 CVE hợp lệ; không nhầm với tuyên bố đã hoàn tất. Có thể dùng “tối thiểu 30 CVE có nhãn được kiểm chứng” theo D-010 để tránh ràng buộc vào một danh sách đang còn một CVE Unresolved. Không cần nâng cam kết lên 100 CVE; đó mới là mục tiêu mở rộng có điều kiện. Không cần đưa số liệu recall hiện tại vào phiếu này.
- **A36 — sản phẩm:** nên nêu công cụ thử nghiệm thu thập bằng chứng qua HTTP, cho ba kết luận và lý do; báo cáo đồ án, mã nguồn, bộ dữ liệu và tài liệu tái lập. Phạm vi công cụ ở mức thử nghiệm phù hợp kế hoạch hiện tại, không hứa một sản phẩm hoàn chỉnh dùng cho mọi CVE.
- **A57/A67 — hai mô hình quan sát:** theo D-040 đây là kế hoạch làm việc nhưng cách đóng khung chính xác còn cần TA xác nhận. Nếu đưa vào nhiệm vụ, thêm một dòng so sánh kết quả khi chỉ có quan sát HTTP với khi có thêm thông tin phiên bản/cấu hình nội bộ được phép sử dụng; sản phẩm vẫn đánh giá từ bên ngoài. Đây là lựa chọn phạm vi cần thống nhất, không coi việc chưa ghi Arm S trong phiếu là lỗi bắt buộc.
- **A34 — Unknown:** giữ phân biệt thiếu bằng chứng với kết luận sai, nhưng tránh để người đọc hiểu rằng Unknown không chịu chi phí trong đánh giá. Các ca Applicable mà phương pháp trả Unknown vẫn nằm trong mẫu số recall theo D-026.
- **Trình bày:** giữ cấu trúc mẫu. Nếu nộp bản in/PDF, chọn đúng sheet đã điền và kiểm tra ngắt trang; sheet ví dụ dùng tham khảo. Không tự suy ra quy định phải xóa sheet ví dụ nếu trường yêu cầu nộp Excel.

## 4. Gợi ý nội dung thay thế cho các ô dài

Đây là nội dung biên tập đề xuất để người dùng lựa chọn, chưa được ghi vào Excel. Các ô chứa thông tin hành chính/ngày/số điện thoại không được tự điền vì cần dữ liệu chính xác của người dùng.

### A26 — Kiến thức

- Các mức đánh giá lỗ hổng: xác định phiên bản bị ảnh hưởng, điều kiện áp dụng CVE trên triển khai cụ thể và bằng chứng khai thác thành công.
- Dữ liệu và chuẩn liên quan đến CVE: NVD, CPE, thông báo bảo mật của nhà cung cấp, CWE, CVSS và CISA KEV.
- Phương pháp hợp nhất bằng chứng theo mức ưu tiên nguồn và xử lý trường hợp thiếu hoặc mâu thuẫn dữ liệu.
- Quy trình xây dựng nhãn chuẩn thông qua kiểm chứng trong môi trường thử nghiệm cách ly.

### A30 — Công nghệ

- Python để xử lý dữ liệu, cài đặt phương pháp và chương trình đánh giá; YAML để mô tả dữ liệu và điều kiện; Git/GitHub để quản lý mã nguồn.
- Docker để xây dựng môi trường thử nghiệm có đối chứng.
- Kỹ thuật nhận diện sản phẩm, phiên bản và dấu hiệu cấu hình qua HTTP.
- Các nền tảng web được khảo sát: WordPress, Drupal, Roundcube, Joomla, Apache và nginx.

### A34 — Kỹ năng

- Thiết kế thí nghiệm có đối chứng về phiên bản và cấu hình, xây dựng bộ dữ liệu với nhãn chuẩn được kiểm chứng.
- Đọc hiểu tài liệu bảo mật và truy vết kết luận đến nguồn bằng chứng.
- Đánh giá phương pháp bằng precision, recall, F1, coverage và tỷ lệ chưa đủ bằng chứng để kết luận.
- Vận hành môi trường thử nghiệm cách ly và tổ chức dữ liệu để tái lập kết quả.

### A36 — Sản phẩm kỳ vọng

- Phương pháp hợp nhất bằng chứng để đánh giá khả năng áp dụng CVE đối với hệ thống web cụ thể.
- Bộ dữ liệu thử nghiệm gồm tối thiểu 30 CVE với các trường hợp có đối chứng và nhãn chuẩn được kiểm chứng.
- Công cụ thử nghiệm thu thập bằng chứng từ mục tiêu web và trả kết luận Applicable / Not Applicable / Unknown kèm lý do.
- Báo cáo đồ án, mã nguồn, bộ dữ liệu và tài liệu hướng dẫn tái lập kết quả.

Nếu tiếp tục cam kết đích danh 32 CVE, thay “tối thiểu 30 CVE” bằng “32 CVE”; không diễn đạt như một kết quả đã đạt đủ nhãn cho toàn bộ tập.

### A40 — Vấn đề thực tiễn

- Đối chiếu sản phẩm và phiên bản với dữ liệu CVE chưa đủ để xác định lỗ hổng có áp dụng cho cấu hình triển khai cụ thể hay không.
- Đồ án đề xuất kết hợp thông tin CVE từ nhiều nguồn với bằng chứng thu thập được, nhằm hỗ trợ kiểm tra điều kiện áp dụng, hạn chế cảnh báo thiếu căn cứ và chỉ rõ trường hợp chưa đủ bằng chứng.
- Hướng tới người đánh giá bảo mật từ bên ngoài, không có quyền đọc cấu hình nội bộ của hệ thống đích.

### A57 — Phân tích thiết kế

- Thiết kế phương pháp hợp nhất bằng chứng theo mức ưu tiên nguồn và quy trình xác lập nhãn chuẩn.
- Xác định mối liên hệ giữa điều kiện áp dụng CVE và các dấu hiệu có thể thu thập qua HTTP.
- Thiết kế thí nghiệm đối chiếu và các chỉ số precision, recall, F1, coverage, Unknown rate.

### A62 — Xây dựng chương trình

- Xây dựng môi trường thử nghiệm cách ly cho các CVE được chọn, với đối chứng về phiên bản và cấu hình phù hợp từng CVE.
- Cài đặt Fusion và bốn phương pháp đối chiếu, chương trình đánh giá và các kiểm tra tính đúng đắn.
- Xây dựng công cụ thử nghiệm thu thập bằng chứng qua HTTP và xuất kết luận kèm lý do.

### A67 — Thử nghiệm và đánh giá

- Chạy thực nghiệm, so sánh các phương pháp bằng precision, recall, F1, coverage và Unknown rate.
- Phân tích các trường hợp kết luận đúng, sai hoặc chưa đủ bằng chứng, cùng giới hạn của quan sát từ bên ngoài.
- Viết báo cáo đồ án, hoàn thiện mã nguồn, dữ liệu và tài liệu hướng dẫn.

Dòng có thể bổ sung nếu thống nhất phạm vi hai mô hình quan sát: “So sánh kết quả khi chỉ quan sát qua HTTP với khi được cung cấp thêm thông tin phiên bản và cấu hình nội bộ.” Không tự áp dụng dòng này như một phương pháp đã được GVHD/TA phê duyệt.

## 5. Phạm vi thao tác

Chỉ đọc hai sheet, cấu trúc/định dạng liên quan, các quyết định và trạng thái dự án. Kiểm tra hình hiển thị phần đầu, mục tiêu, kế hoạch và đối chiếu mẫu. Không sửa/ghi lại Excel, không thu thập lab, không chạy benchmark, không thay đổi nhãn hoặc phương pháp. Nội dung mẫu GPS ở B47 thuộc vùng gộp A47:K49 và không xuất hiện trong hình xem trước, nên không coi là lỗi nội dung đang hiển thị cần chặn nộp.

## 6. Đã sửa theo yêu cầu tiếp theo của người dùng

**Đính chính sau phản hồi của người dùng:** bản xuất trong mục này có lỗi thứ tự phần tử định dạng khiến Excel yêu cầu phục hồi và mất khuôn. Các kiểm tra thư viện/hình xem trước ở lượt đó chưa đủ chứng minh tương thích Excel. Bản này đã được thu hồi khỏi thư mục đầu ra; dùng bản sửa lỗi được kiểm tra bằng Excel ở mục 7.

- Người dùng yêu cầu sửa phiếu, xác nhận ngày bắt đầu **12/10/2026**, kết thúc **30/12/2026**, và xác nhận số điện thoại đầy đủ có số 0 đầu. Bản hoàn thiện: `outputs/phieu-giao-nhiem-vu-01a14a58/phieu-giao-nhiem-vu-da-chinh.xlsx`. Giữ bản gốc để đối chiếu.
- Sửa nội dung theo các gợi ý trên: tên đề tài tự nhiên hơn, phân biệt khả năng khai thác với khai thác thành công, giảm thuật ngữ triển khai, điều chỉnh các phát biểu về công cụ hiện có và sản phẩm kỳ vọng. Mục tiêu bộ dữ liệu dùng mức tối thiểu 30 CVE theo D-010; không tự bổ sung cam kết hai mô hình quan sát hay 100 CVE.
- Hai ngày được lưu dưới dạng ngày thực, hiển thị `dd/mm/yyyy`; điện thoại lưu dạng văn bản, giữ số 0 đầu. Điều chỉnh các giai đoạn sang tuần 1–3, 2–5, 3–6, 5–10 và 9–12, với tuần 1 bắt đầu 12/10/2026. Dòng khối lượng 17 tuần của mẫu được giữ nguyên; tiêu đề kế hoạch ghi rõ mốc tính tuần của lịch cá nhân.
- Dùng Artifact Tool để sửa và tính lại, kiểm tra không phát sinh lỗi công thức trong vùng đã sửa. Kết quả xuất thông thường làm mất một số thành phần mẫu, nên ghép riêng các giá trị/định dạng đã sửa vào gói XLSX gốc để giữ cấu trúc mẫu. Chỉ phần dữ liệu sheet 1 và các định dạng cần thiết thay đổi; sheet ví dụ, liên kết ngoài, thiết lập máy in và các phần khác giữ nguyên byte. Các thành phần ngoài sheetData trong sheet 1 (vùng gộp, ô lựa chọn, siêu liên kết, bảo vệ, cột và thiết lập in) đã kiểm tra giữ nguyên.
- Đọc lại file đã lưu bằng một thư viện độc lập: xác nhận ngày, điện thoại dạng văn bản đủ chữ số, toàn bộ giá trị sửa và công thức tên ở phần ký; không có thay đổi ngoài phạm vi. Đã xem hình phần đầu, nội dung và phần ký. Công cụ xem trước tự ép chuỗi điện thoại thành số nên hình không giữ số 0 đầu; XML trong file và bộ đọc độc lập đều xác nhận giá trị đầy đủ và định dạng Text. Không sửa dữ liệu đúng để chiều theo lỗi hiển thị này.
- Kiểm tra trực tiếp bằng Excel không thực hiện được trong môi trường hiện tại (COM E_ACCESSDENIED); chưa xác nhận ngắt trang in gốc của Excel. Không yêu cầu quyền bổ sung vì các kiểm tra dữ liệu/định dạng và tính toàn vẹn mẫu đã hoàn tất.
- SHA256 bản hoàn thiện: `a59e6d00db2d4a9289f585fab6b4405531f12f01fdc56c4733d57c9592e13363`. Bằng chứng kiểm tra: `tmp/phieu-edit-2026-10-25/verification.json`. Không sửa quyết định phương pháp, lab, nhãn hay kết quả đánh giá.

## 7. Sửa lỗi tương thích Excel sau phản hồi

- Người dùng gửi ảnh thông báo Excel phục hồi và loại `xl/styles.xml`. Đọc log phục hồi tại đường dẫn trong ảnh; xác định bốn định dạng mới có thứ tự `protection` rồi `alignment`, trái thứ tự CT_Xf cần `alignment`, `protection`, `extLst`. Nguyên nhân nằm trong bước ghép định dạng, không phải dữ liệu của người dùng. Các phép kiểm cú pháp XML/ZIP, openpyxl và hình xem trước đã bỏ lọt lỗi này. Tài liệu tham chiếu chính thức: [Microsoft Open XML CellFormat](https://learn.microsoft.com/en-us/dotnet/api/documentformat.openxml.spreadsheet.cellformat?view=openxml-3.0.1).
- Dựng lại từ bản gốc nguyên vẹn đã lưu dưới `tmp/phieu-edit-2026-10-25/source.xlsx`, giữ toàn bộ nội dung đã được người dùng chấp thuận. Không dùng `research/phieu-giao-nhiem-vu/Book1.xlsx` hiện tại làm nguồn vì file đó đã thay đổi sau thao tác phục hồi/lưu của người dùng.
- Sửa thứ tự phần tử và kiểm tra ràng buộc cấu trúc trước xuất. Mở bằng Microsoft Excel với chế độ nạp bình thường, chỉ đọc, không cập nhật liên kết ngoài và tắt sự kiện/macro; kiểm tra ngày, điện thoại đủ số, định dạng tiêu đề hai sheet, màu nền, vùng gộp/xuống dòng và công thức tên phần ký.
- Lưu bản chuẩn hóa bằng chính Excel, đặt khổ A4, vừa một trang theo chiều ngang, ngắt trang trước mục 4 và tăng chiều cao dòng ghi chú khối lượng để không mất chữ. Không giảm cỡ chữ. Khi xem bản in, tạm tắt tùy chọn Excel tự chuyển A4 thành Letter; khôi phục giá trị cũ trong cùng phiên khi kết thúc. Tham chiếu: [Microsoft MapPaperSize](https://learn.microsoft.com/en-us/office/vba/api/excel.application.mappapersize).
- Đối chiếu bản Excel lưu với bản nội dung đã sửa: mọi giá trị, công thức, vùng gộp, font, màu nền, đường viền và định dạng số của cả hai sheet giữ nguyên; thay đổi bố cục in có chủ đích như trên. Bản Excel chuẩn hóa có thể sắp xếp lại cấu trúc gói; không còn khẳng định các phần gói giữ nguyên byte sau bước này.
- Mở lại **đúng file cuối** bằng Excel ở chế độ chỉ đọc, không thay nội dung rồi mới xuất hình kiểm tra. Kiểm tra đạt: hai sheet, dữ liệu/ngày/điện thoại đúng, định dạng còn đầy đủ; PDF kiểm tra có **2 trang A4**, trang 1 kết thúc mục 3.5, trang 2 bắt đầu mục 4 và có đủ hai vùng ký. Đã xem cả hai trang. PDF/hình chỉ là bằng chứng kiểm tra, không phải đầu ra bổ sung.
- Bản giao mới: `outputs/phieu-giao-nhiem-vu-01a14a58/phieu-giao-nhiem-vu-da-sua-loi.xlsx`, SHA256 `c931f803ca09dfd0483c6011f59b28a9c767c39c4c2877551c19acbb368b45b1`. Bản lỗi cũ chuyển vào `tmp/phieu-edit-2026-10-25/broken-export-do-not-use.xlsx` để điều tra, tránh tiếp tục dùng nhầm.
- Bằng chứng: `final-repair-verification.json`, `excel-verification.json`, `excel-preview.pdf`, `excel-final-page-{1,2}.png` dưới thư mục kiểm tra. Không thay phương pháp, kết quả nghiên cứu hoặc truy cập lab.

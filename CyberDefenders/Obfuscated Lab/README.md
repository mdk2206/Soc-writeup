# Obfuscated Lab

## 1. Bối cảnh 

Trong quá trình làm việc của một chuyên viên SOC, hệ thống phát hiện và phản ứng điểm cuối (EDR) của doanh nghiệp có thể phát ra cảnh báo về hoạt động bất thường trên máy của người dùng. Trong một trường hợp, một người dùng báo nhận được email chứa một file DOC từ người gửi không rõ danh tính, sau đó đã gửi tài liệu này để phân tích nhằm đảm bảo nó không gây rủi ro an ninh.

Nhiệm vụ của mình là đóng vai chuyên viên SOC: giải mã (deobfuscate) mã độc VBA và JavaScript nhiều giai đoạn nằm trong tài liệu Word bằng Oledump, olevba, CyberChef và WSH, từ đó trích xuất các IOCs và dựng lại luồng thực thi của mã độc. Công cụ sử dụng trong bài: CmdWatcher, Oledump, sha256sum, olevba, dd, VS Code, CyberChef.

## 2. Điều tra

### Q1: What is the SHA256 hash of the DOC file?

- Mình sử dụng công cụ `sha256sum` để lấy dấu vân tay định danh của tệp mẫu: `sha256sum 49b367ac261a722a7c2bbbc328c32545 `.

<img width="1007" height="83" alt="image" src="https://github.com/user-attachments/assets/c676c5d6-ef14-48ad-889c-d54168bd8081" />

- Kết quả thu được mã băm sha256 có giá trị là `ff2c8cadaa0fd8da6138cce6fce37e001f53a5d9ceccd67945b15ae273f4d751`

### Q2: Multiple streams contain macros in this document. Provide the number of the lowest one.

- Mình sử dụng công cụ `oledump.py` để liệt kê danh sách toàn bộ luồng dữ liệu và tìm các luồng chứa mã VBA macro: `python3 ~/oledump.py 49b367ac261a722a7c2bbbc328c32545`

<img width="772" height="477" alt="image" src="https://github.com/user-attachments/assets/9c64f4b9-dd75-4982-9651-b514c55939cb" />

- Kết quả quét hiển thị hai luồng được gắn cờ macro (`M` và `m`):

  -  Stream `8` (`M`): `Macros/VBA/Module1` — luồng chứa mã nguồn VBA thực thi chính.
  -  Stream `9` (`m`): `Macros/VBA/ThisDocument` — luồng khai báo mặc định của tài liệu.
 
### Q3: What is the decryption key of the obfuscated code?

- Mình sử dụng `oledump.py` với tham số `-s 8` và `-v` để giải nén toàn bộ mã nguồn VBA trong luồng macro thấp nhất: `python3 ~/oledump.py -s 8 -v 49b367ac261a722a7c2bbbc328c32545`

<img width="1122" height="772" alt="image" src="https://github.com/user-attachments/assets/70cd9250-8294-4064-b9db-c64f02674e72" />

<img width="1037" height="821" alt="image" src="https://github.com/user-attachments/assets/d16cbbd9-6c46-4026-8768-f8f71e7c0bcb" />

<img width="838" height="563" alt="image" src="https://github.com/user-attachments/assets/ce2c4131-95a1-4e9d-aa06-4d093f39e905" />

- Có thể thấy được khi tài liệu được mở, hàm `AutoOpen()` đọc toàn bộ tệp `.doc` ở chế độ nhị phân và dùng biểu thức chính quy tìm chuỗi đánh dấu dài 80 ký tự:`MxOH8pcrlepD3SRfF5ffVTy86Xe41L2qLnqTd5d5R7Iq87mWGES55fswgG84hIRdX74dlb1SiFOkR1Hh`

- Macro trích xuất `16.828 bytes` đứng ngay sau chuỗi đánh dấu này, giải mã bằng vòng lặp XOR biến thiên trong hàm `Q7JOhn5pIl648L6V43V` , rồi lưu kết quả xuống đường dẫn `%APPDATA%\Microsoft\Windows\maintools.js` (biến `OBKHLrC3vEDjVL`).

- Ở cuối hàm `AutoOpen()`, mã độc khởi tạo đối tượng `WScript.Shell` để thực thi `maintools.js` và truyền kèm chuỗi `EzZETcSXyKAdF_e5I2i1` qua tham số dòng lệnh làm khóa giải mã cho lớp JavaScript bị làm rối bên trong


### Q4: What is the name of the dropped file?

- Từ Q3 chúng ta xác định được toàn bộ dữ liệu đã giải mã được ghi trực tiếp thành tệp `maintools.js` trước khi kích hoạt qua `WScript.Shell`.

### Q5: This script uses what language?

- Trong mã nguồn VBA ở Stream 8, tệp `maintools.js` được gọi thực thi trực tiếp thông qua đối tượng `WScript.Shell` (`wscript.exe` của Windows Script Host).

- Sau đó mình tiến hành giải mã khối 16.828 bytes đứng sau chuỗi đánh dấu trong tệp `.doc` bằng vòng lặp XOR động của `Module1`:

<img width="1713" height="767" alt="image" src="https://github.com/user-attachments/assets/b2c51937-a60a-4e52-a863-e3513980fa9d" />

- Mã nguồn thu được sử dụng ngôn ngữ `JScript` (biến thể ECMAScript của Microsoft chạy trên Windows Script Host), nhận diện trực tiếp qua các đối tượng đặc thù của WSH như `WScript.Arguments` và `WScript.Quit()` kết hợp với giải mã Base64/RC4 (`LXv5`, `CpPT`) và `eval()`:

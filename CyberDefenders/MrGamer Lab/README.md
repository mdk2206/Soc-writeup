# MrGamer Lab
## 1. Bối cảnh 

Bài Lab cung cấp một ảnh hệ thống Linux của một người dùng thích chơi game và trò chuyện với bạn bè. Trong các artifact của hệ thống có những hoạt động đáng ngờ được ghi nhận.

Nhiệm vụ của mình là đóng vai chuyên viên SOC: phân tích ảnh hệ thống để phát hiện các bất thường, dựng lại hành vi của người dùng và lần theo các dấu vết số, đồng thời trả lời các câu hỏi theo ngữ cảnh dựa trên bằng chứng thu được từ hệ thống bị xâm nhập. Công cụ sử dụng trong bài: CyberChef, DCode, DB Browser for SQLite, Unfurl, Arsenal Image Mounter, Autopsy.

## 2. Điều tra

### Q1: What is the name of the utility or library for which the user was exploring exploits?

- Đầu tiên, sau khi nạp ảnh đĩa `LenovoFinal.E01` vào Autopsy, mình truy cập vào `/home/rafael/.bash_history` để xem lịch sử các câu lệnh mà người dùng `rafael` đã chạy trên terminal.

<img width="1912" height="972" alt="image" src="https://github.com/user-attachments/assets/670ae5cb-500b-4e00-b13b-f4899854c99f" />

- Quan sát chuỗi lệnh bên trong cho thấy `rafael` đã cố tình gỡ bỏ OpenJDK 11 để hạ cấp xuống `openjdk-8-jdk`, clone công cụ tạo máy chủ chuyển hướng LDAP `marshalsec`, tải script `powercat.ps1` và clone kho mã khai thác `https://github.com/xiajun325/apache-log4j-rce-poc.git` (sau đó biên dịch file `Log4jRCE.java`).

- Tiếp theo, mình mở thư mục `/home/rafael/` trên Autopsy thì thấy xuất hiện thư mục `minecraft` nằm ngay cạnh các thư mục mã khai thác vừa clone, cho thấy hệ thống mục tiêu mà người dùng nhắm tới là máy chủ trò chơi Minecraft (chạy trên nền tảng Java).

- Để kiểm chứng chéo qua trình duyệt, mình tìm đến đường dẫn `/home/rafael/snap/firefox/common/.mozilla/firefox/mcrcm1xn.default/` (do Firefox trên bản Ubuntu này được cài dưới dạng gói Snap), export đồng thời hai file `places.sqlite` và `places.sqlite-wal` ra ngoài rồi mở bằng DB Browser for SQLite.

- Kiểm tra bảng `moz_places`, mình thấy rõ lịch sử người dùng liên tục tìm kiếm và đọc tài liệu khai thác như `hack minecraft log4j`, `metasploit log4j` và bài viết Exploit-DB *"Apache Log4j 2 - Remote Code Execution (RCE)"*.

<img width="1917" height="1020" alt="image" src="https://github.com/user-attachments/assets/c2d7222f-3612-42fb-a332-ac14c601e790" />

- Tổng hợp dữ liệu từ cả lịch sử dòng lệnh lẫn trình duyệt và đối chiếu với gợi ý `***4*`, mình loại trừ `minecraft`  và `marshalsec`/`metasploit`  để chốt thư viện bị khai thác lỗ hổng là `log4j`.

### Q2: What is the version ID number of the operating system on the machine?

- Để xác định số phiên bản hệ điều hành trên máy của kẻ tấn công (`LenovoFinal.E01`), mình kiểm tra các tệp cấu hình hệ thống lưu thông tin bản phân phối Linux trên Autopsy.

- Ban đầu khi kiểm tra `/etc/os-release`, tệp này chỉ có kích thước `21` byte do đây là một liên kết mềm (symbolic link) trỏ tới tệp cấu hình gốc nằm ở `/usr/lib/os-release`.

<img width="1917" height="1015" alt="image" src="https://github.com/user-attachments/assets/556b9dce-86ce-4d60-ae60-6ecf0faa3784" />

- Tiếp theo, mình điều hướng theo đường dẫn `/vol_vol5/usr/lib` trên cây thư mục bên trái và chọn tệp `os-release` (dung lượng `373` byte) trong bảng `Listing`.

<img width="1917" height="1020" alt="image" src="https://github.com/user-attachments/assets/7eac9526-6cca-4b78-a5b3-2d517db7d800" />

- Quan sát khung xem nội dung `Data Content` ở tab `Text`, tệp hiển thị đầy đủ thông tin hệ điều hành là `PRETTY_NAME="Ubuntu 21.10"`, `VERSION="21.10 (Impish Indri)"` và trường `VERSION_ID="21.10"`.


### Q3: What is the hostname of the computer?

- Trên hệ điều hành Ubuntu, hostname của máy tính được lưu trữ trực tiếp bên trong tệp cấu hình hệ thống `/etc/hostname`.

- Tiếp theo mình điều hướng theo đường dẫn `/vol_vol5/etc` và bấm chọn tệp `hostname` (dung lượng `14` byte) trong bảng `Listing`.

<img width="1917" height="1016" alt="image" src="https://github.com/user-attachments/assets/44c47db4-7cee-467b-8738-4ee2538fd2e8" />

- Quan sát khung xem nội dung `Data Content` ở tab `Text` mình thấy tệp hiển thị chuỗi ký tự `rshell-lenovo`.

### Q4: What is one anime that the user likes?

- Để tìm hiểu sở thích cá nhân của người dùng (`rafael`), mình kiểm tra dữ liệu email lưu trữ cục bộ của ứng dụng Mozilla Thunderbird trên phân vùng `vol5` tại đường dẫn `/home/rafael/.thunderbird/vrvcx2qf.default-release/`.

<img width="1917" height="1016" alt="image" src="https://github.com/user-attachments/assets/e0d8dfbc-f12b-4b1a-8db5-6323e539c8ab" />

- Mình trích xuất tệp cơ sở dữ liệu chỉ mục toàn văn `global-messages-db.sqlite` từ Autopsy ra ngoài và mở bằng công cụ DB Browser for SQLite.

- Tại thẻ `Execute SQL`, mình thực thi câu truy vấn tìm kiếm từ khóa `anime` trong cả tiêu đề (`c1subject`) lẫn nội dung thư (`c0body`) của bảng `messagesText_content`:

  -  `SELECT docid, c3author, c1subject`
  - `FROM messagesText_content`
  - `WHERE c1subject LIKE '%anime%' OR c0body LIKE '%anime%';`

<img width="1917" height="975" alt="image" src="https://github.com/user-attachments/assets/03c84e07-3d28-450c-8916-c37807cb2061" />

- Truy vấn trả về 2 bản ghi từ Twitter: bản ghi docid 70 là thông báo về tiền điện tử, trong khi bản ghi docid 69 có tiêu đề đầy đủ hiển thị ở khung Edit Database Cell là Attack on Titan Wiki Tweeted: `New Attack on Titan illustration`.

### Q5: What is the UUID for the attacker's Minecraft account?

- Để xác định mã định danh duy nhất (UUID) của tài khoản Minecraft mà kẻ tấn công (`rafael`) sử dụng, mình kiểm tra thư mục dữ liệu trò chơi tại đường dẫn `/vol_vol5/home/rafael/.minecraft` trên Autopsy.
- Đầu tiên, khi mở tệp `launcher_accounts.json` (dung lượng `2818` byte), khung `Data Content` hiển thị thông tin tài khoản Xbox đang đăng nhập với tên nhân vật (`name`) là `n30forever` và mã rút gọn (`id`) là `8b0dec19b463477e9548eef20c861492`.

<img width="1917" height="1017" alt="image" src="https://github.com/user-attachments/assets/980a3c7d-2f36-4955-bcf6-7515d470fdf6" />

- Tiếp theo, mình kiểm tra tệp `usercache.json` (dung lượng `109` byte) nằm cùng thư mục để lấy chuỗi UUID theo định dạng chuẩn có dấu gạch ngang:

<img width="1917" height="1015" alt="image" src="https://github.com/user-attachments/assets/cf01a49e-6915-4607-85b4-4ae63052a301" />

- Nội dung tệp `usercache.json` ghi nhận đầy đủ cặp giá trị `"name":"n30forever"` và `"uuid":"8b0dec19-b463-477e-9548-eef20c861492"`.

### Q6: What networking/VPN tool did the user install on the machine via the terminal? (one word, as it appears in the install command)

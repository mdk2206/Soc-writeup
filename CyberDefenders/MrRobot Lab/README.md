# MrRobot Lab
## 1. Bối cảnh 

Bài Lab mô phỏng một sự cố trong đó một nhân viên báo cáo máy tính của mình bắt đầu hoạt động bất thường sau khi nhận được một email đáng ngờ về bản cập nhật bảo mật. Đội ứng cứu sự cố đã thu thập một số bản memory dump từ các máy nghi ngờ bị ảnh hưởng để phục vụ điều tra.

Nhiệm vụ của mình là đóng vai chuyên viên SOC: phân tích các memory dump bằng Volatility Framework để dựng lại chuỗi tấn công nhiều giai đoạn, xác định mã độc, cơ chế persistence, việc đánh cắp thông tin đăng nhập, lateral movement và các liên lạc C2 giữa các hệ thống bị xâm nhập, từ đó giúp đội SOC hiểu rõ diễn biến sự cố. Công cụ sử dụng trong bài: Volatility 2, Volatility 3, Rstudio.

## 2. Điều tra

### Q1: Machine:Target1 What email address tricked the front desk employee into installing a security update?

- Ở câu này mình dùng Volatility2 để xác định profile và KDBG cho memory dump của `Target1` (`target1/Target1-1dd8701f.vmss`), sau đó chạy `pstree` để xem cây tiến trình và thấy `OUTLOOK.EXE` đang chạy với PID `3196`.

<img width="1172" height="355" alt="image" src="https://github.com/user-attachments/assets/a77c59eb-6019-4d25-8cd9-de46baa52f62" />

<img width="1142" height="782" alt="image" src="https://github.com/user-attachments/assets/ab32d7e8-7ddd-4c3e-86ae-cc251b429b0a" />

- Tiếp theo mình dump riêng vùng nhớ của tiến trình `OUTLOOK.EXE` bằng `memdump -p 3196 -D dump_q1/` rồi dùng `strings` kết hợp `grep "From: "` trên tệp `dump_q1/3196.dmp` để lọc tiêu đề người gửi.

<img width="1076" height="112" alt="image" src="https://github.com/user-attachments/assets/ad4dfcc2-a61f-41f4-b16f-897810db49eb" />

<img width="487" height="80" alt="image" src="https://github.com/user-attachments/assets/0006a9e6-9202-449d-9b04-3e6f899265cc" />

- Kết quả trả về địa chỉ gửi thư giả mạo bản cập nhật bảo mật là `The Whit3R0s3 <th3wh1t3r0s3@gmail.com>`.

### Q2: Machine:Target1 What is the filename that was delivered in the email?

- Do phần thân HTML của bức thư không nằm liền kề với header trong vùng nhớ dump riêng của OUTLOOK.EXE, mình quét toàn bộ ảnh bộ nhớ Target1-1dd8701f.vmss bằng strings kết hợp grep lọc theo từ khóa Update Your VPN Client và các mẫu liên quan đến VPN/tệp tải về: `strings -n 6 target1/Target1-1dd8701f.vmss | grep -iE "Update Your VPN Client|vpn.*(exe|zip|msi|scr|bat|ps1|http)|http.*vpn"`


<img width="1712" height="302" alt="image" src="https://github.com/user-attachments/assets/080c93c2-cbf1-4f25-8b7c-8a19229a9965" />

-  Kết quả trả về nội dung email lừa đảo mạo danh AllSafe IT Support Desk yêu cầu tải bản cập nhật phần mềm VPN qua đường dẫn http://180.76.254.120/AnyConnectInstaller.exe, mình xác định được tên tệp là `AnyConnectInstaller.exe`.

### Q3: Machine:Target1 What is the name of the rat's family used by the attacker?

- Sau khi xác định tệp độc hại được phát tán qua email lừa đảo ở câu 2 là `AnyConnectInstaller.exe`, mình dùng plugin `filescan` của Volatility 2 để tìm vị trí của tệp này trong ảnh bộ nhớ `target1/Target1-1dd8701f.vmss`: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 filescan | grep -i "AnyConnectInstaller.exe"`

<img width="1108" height="195" alt="image" src="https://github.com/user-attachments/assets/e315425e-f029-4e7e-bee6-5ba15eb947e9" />

- Kết quả trả về các bản ghi của `AnyConnectInstaller.exe` tại `\Users\frontdesk\Downloads\` (như offset `0x000000003e0bc5e0`) và `\Users\anyconnect\AnyConnect\`. Sau đó mình dùng plugin `dumpfiles` với tham số `-Q 0x000000003e0bc5e0` để trích xuất tệp ra thư mục `dump_q3/` và tính giá trị hash:

<img width="1156" height="257" alt="image" src="https://github.com/user-attachments/assets/c04bd4e5-2cfa-4b2d-a2b8-28af62e0bd41" />

- Cuối cũng mình lấy mã SHA-256 của tệp dữ liệu gốc `file.None.0x858aef78.dat` (`94a4ef65f99c594a8bfbfbc57f369ec2b6a5cf789f91be89976086aaa507cd47`) tra cứu trên VirusTotal cho thấy có tới `63/70` hãng bảo mật cảnh báo độc hại, trong đó nhiều hãng (như Alibaba và AliCloud với chữ ký `Win32/Xtrat`) nhận diện đây là mã độc điều khiển từ xa thuộc họ `XtremeRAT`.

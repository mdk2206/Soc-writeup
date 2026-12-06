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

### Q4: Machine:Target1 The malware appears to be leveraging process injection. What is the PID of the process that is injected?

- Ban đầu, mình chạy plugin `malfind` nhưng không phát hiện header PE (`MZ`) lộ diện trong các vùng nhớ `PAGE_EXECUTE_READWRITE` do XtremeRAT sử dụng kỹ thuật rút ruột tiến trình (Process Hollowing).

<img width="997" height="781" alt="image" src="https://github.com/user-attachments/assets/fb7144dc-3412-4cc6-8e97-af3d56ec5e5b" />

- Để truy vết tiến trình đang bị mã độc chiếm quyền điều khiển và giao tiếp về máy chủ C2, mình dùng plugin `netscan` kiểm tra toàn bộ các kết nối mạng đang hoạt động trên `Target1`: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 netscan`.

<img width="1347" height="793" alt="image" src="https://github.com/user-attachments/assets/9baa2989-93a6-427f-90c1-c091e6a774b3" />

- Kết quả `netscan` phát hiện tiến trình `iexplore.exe` (PID `2996`) đang duy trì kết nối `ESTABLISHED` tới `180.76.254.120:22` — trùng khớp với địa chỉ IP máy chủ của kẻ tấn công đã phát tán `AnyConnectInstaller.exe` ở câu 2.

### Q5: Machine:Target1 What is the unique value the malware is using to maintain persistence after reboot?

- Để kiểm tra cơ chế duy trì quyền truy cập (persistence) sau khi khởi động lại của mã độc XtremeRAT trên Windows, mình sử dụng plugin `printkey` của Volatility 2 để truy vấn nhánh Registry tự khởi động `Microsoft\Windows\CurrentVersion\Run`:  `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 printkey -K "Microsoft\Windows\CurrentVersion\Run"`.

<img width="1147" height="263" alt="image" src="https://github.com/user-attachments/assets/f3f141b4-e7c2-49df-9802-c9701df4b15b" />

- Kết quả trích xuất từ`\SystemRoot\System32\Config\SOFTWARE` cho thấy mã độc đã thêm một giá trị mới (kiểu `REG_EXPAND_SZ`) mang tên `MrRobot` trỏ trực tiếp tới tệp thực thi độc hại `c:\users\anyconnect\AnyConnect\AnyConnectInstaller.exe`, giúp mã độc tự động kích hoạt mỗi khi hệ thống khởi động lại.

### Q6: Machine:Target1 Malware often uses a unique value or name to ensure that only one copy runs on the system. What is the unique name the malware is using?

- Để kiểm tra cơ chế ngăn chạy trùng lặp tiến trình của mã độc XtremeRAT bên trong tiến trình bị tiêm mã `iexplore.exe` (PID `2996`), trước tiên mình dùng plugin `handles` để liệt kê toàn bộ các handles mà tiến trình này đang mở: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 handles -p 2996`.

<img width="1577" height="722" alt="image" src="https://github.com/user-attachments/assets/ec8cabc9-2a70-4357-ac7e-179769511191" />

- Quan sát cột `Type` trong kết quả trả về thấy xuất hiện các đối tượng loại `Mutant` chính là tên gọi của Mutex trong nhân Windows, thường được mã độc dùng để đánh dấu và tránh chạy nhiều bản sao cùng lúc. Mình thêm tham số `-t Mutant` để lọc riêng nhóm đối tượng này: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 handles -p 2996 -t Mutant`.

<img width="976" height="462" alt="image" src="https://github.com/user-attachments/assets/fa31d7d4-f7b8-46e0-bba3-0275fe2244e4" />

- Loại bỏ các mutex mặc định của Windows/Internet Explorer (`RasPbFile`, `Zones*CounterMutex`) và các hook của `TeamViewer` (`TeamViewerHooks_*`), kết quả cho thấy mã độc đã tạo một đối tượng `Mutant` mang tên `fsociety0.dat` tại handle `0x150` (`0x85d11700`) để đảm bảo chỉ có một thực thể mã độc hoạt động trên hệ thống.

### Q7: Machine:Target1 It appears that a notorious hacker compromised this box before our current attackers. Name the movie he or she is from.

- Để tìm dấu vết của đối tượng từng xâm nhập máy `Target1` trước đó, mình kiểm tra danh sách các tài khoản người dùng tồn tại trên hệ thống bằng cách dùng plugin `filescan` trích xuất tên các thư mục nằm trong `\Users\`: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 filescan | grep -Fi '\Users\' | awk -F'\\' '{print $5}' | sort -u`.

<img width="1285" height="276" alt="image" src="https://github.com/user-attachments/assets/7936d7c2-4e94-4914-a1e2-5bd47744d5a0" />

- Bên cạnh các tài khoản hợp lệ (`Administrator.front-desk-PC`, `frontdesk`, `Public`) và thư mục do mã độc hiện tại tạo ra (`anyconnect`), kết quả phát hiện một tài khoản bất thường mang tên `zerocool`.

- Sau đó mình có tìm hiểu Zero Cool là bí danh hacker khét tiếng của nhân vật chính Dade Murphy trong bộ phim điện ảnh kinh điển về tin tặc phát hành năm 1995 mang tên `Hackers`.

### Q8: Machine:Target1 What is the NTLM password hash for the administrator account?

- Để trích xuất mã băm mật khẩu của các tài khoản người dùng cục bộ lưu trong nhánh Registry `SAM`, mình sử dụng plugin `hashdump`: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 hashdump`.

<img width="802" height="111" alt="image" src="https://github.com/user-attachments/assets/b67ed894-1cfa-42b2-84d4-4e7ebf0c5637" />

- Kết quả trả về thông tin băm của các tài khoản theo định dạng `<Username>:<RID>:<LM_Hash>:<NTLM_Hash>:::`

- Trong dòng của tài khoản `Administrator` chuỗi 32 ký tự `79402b7671c317877b8b954b3311fa82` chính là NTLM password hash cần tìm.

### Q9: Machine:Target1 The attackers appear to have moved over some tools to the compromised front desk host. How many tools did the attacker move?

- Từ kết quả ở Q4 cho thấy tiến trình bị tiêm mã `iexplore.exe` (PID `2996`) đang duy trì kết nối C2 với máy chủ kẻ tấn công (`180.76.254.120`) và mở cửa sổ dòng lệnh `cmd.exe` (PID `1856`), mình sử dụng plugin `consoles` để kiểm tra bộ đệm màn hình và lịch sử lệnh :` vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 consoles`.

<img width="1196" height="781" alt="image" src="https://github.com/user-attachments/assets/0fdbe560-2b67-45c3-a8d2-6307e64003cc" />

- Kết quả màn hình `cmd.exe` ghi lại thao tác kẻ tấn công di chuyển vào thư mục `C:\Windows\Temp` trên máy nạn nhân `Target1` (`FRONT-DESK-PC`) và liệt kê danh sách tệp bằng lệnh `dir`. Dựa vào mốc thời gian tạo tệp, kẻ tấn công đã đẩy 3 công cụ từ máy chủ C2 (`180.76.254.120`) sang `C:\Windows\Temp` qua kênh điều khiển của XtremeRAT trong cùng một lượt (`06:44 AM` – `06:45 AM` ngày `10/09/2015`): `Rar.exe`, `nbtscan.exe`, `wce.exe`.

### Q10: Machine:Target1 What is the password for the front desk local administrator account?

- Mình sẽ tiếp tục phân tích đầu ra của plugin `consoles` ở câu 9. Ở cửa sổ dòng lệnh `cmd.exe` (PID `3064`), kẻ tấn công đã chạy lệnh `runas /profile /user:Administrator cmd` để mở một phiên dòng lệnh mới dưới quyền quản trị viên cục bộ `FRONT-DESK-PC\Administrator` (`cmd.exe` PID `3784`), qua đó nạp thông tin xác thực của tài khoản này vào tiến trình `lsass.exe`.

<img width="1372" height="807" alt="image" src="https://github.com/user-attachments/assets/168c8b9f-52cf-4d36-9c26-d34c8314f3e6" />

- Trong phiên `cmd.exe` (PID `3784`) tại thư mục `C:\Windows\Temp`, kẻ tấn công tiếp tục thực thi công cụ `wce.exe -w` để trích xuất mật khẩu dạng rõ từ vùng nhớ WDigest của `lsass.exe`. Bộ đệm màn hình console ghi lại nguyên vẹn kết quả hiển thị: `Administrator\front-desk-PC:flagadmin@1234`.

<img width="686" height="93" alt="image" src="https://github.com/user-attachments/assets/f801b3d6-d7a4-4acf-96d1-11dec8de5d47" />

### Q11: Machine:Target1 What is the std create data timestamp for the nbtscan.exe tool?

- Để kiểm tra siêu dữ liệu MFT (Master File Table) của tệp công cụ `C:\Windows\Temp\nbtscan.exe` trong bộ nhớ, mình sử dụng plugin `mftparser`: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 mftparser | grep -i -B 10 -A 8 "Windows\\\\Temp\\\\nbtscan.exe"`

<img width="1300" height="420" alt="image" src="https://github.com/user-attachments/assets/619dad44-1cb9-43b2-89c7-21b938881862" />

- Cột `Creation` dưới `$STANDARD_INFORMATION` cho thấy thời điểm tệp `nbtscan.exe` được tạo trên hệ thống là `2015-10-09 10:45:12 UTC+0000` (trùng khớp với dấu thời gian ở `$FILE_NAME`, chứng tỏ tệp không bị chỉnh sửa mốc thời gian).

### Q12: Machine:Target1 The attackers appear to have stored the output from the nbtscan.exe tool in a text file on a disk called nbs.txt. What is the IP address of the first machine in that file?

- Vì tệp `Windows\Temp\nbs.txt` có dung lượng nhỏ và nằm dưới dạng dữ liệu thường trú (resident) trong bản ghi MFT được nạp vào bộ nhớ đệm, mình sử dụng plugin `mftparser` để trích xuất bản ghi MFT và nội dung thuộc tính `$DATA` của `nbs.txt`: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 mftparser | grep -i -B 5 -A 35 "nbs.txt"`

<img width="1312" height="717" alt="image" src="https://github.com/user-attachments/assets/a430c4b0-4880-4cd7-a97f-3ba885c44f6b" />

- Phần hex/ASCII dưới mục `$DATA` cho thấy danh sách các máy chủ và máy trạm trong domain `ALLSAFECYBERSEC` được `nbtscan.exe` ghi lại trong đó địa chỉ IP của máy đầu tiên xuất hiện trong tệp `nbs.txt` là `10.1.1.2`.

### Q13: 

- Để xác định kết nối mạng của mã độc đang ẩn mình trong tiến trình `iexplore.exe` (PID `2996`), mình sử dụng plugin `netscan`: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 netscan | grep -iE "iexplore"`

<img width="1020" height="82" alt="image" src="https://github.com/user-attachments/assets/3c47e2f1-f756-464e-9458-febb042a48e3" />

- Kết quả cho thấy địa chỉ IP đầy đủ và cổng mà mã độc sử dụng để giao tiếp với máy chủ C2 là Địa chỉ IP đầy đủ và cổng mà mã độc sử dụng để giao tiếp với máy chủ C2 là `180.76.254.120:22`.

### Q14: Machine:Target1 It appears the attacker also installed legit remote administration software. What is the name of the running process?

- Để kiểm tra các tiến trình đang chạy trên máy `Target1` và phát hiện phần mềm điều khiển từ xa hợp pháp được cài đặt thêm, mình sử dụng plugin `pslist` và `pstree`: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 pslist`.

<img width="1250" height="781" alt="image" src="https://github.com/user-attachments/assets/b9e5a0ab-c67f-447f-a08b-94fa3292c57f" />

<img width="1000" height="785" alt="image" src="https://github.com/user-attachments/assets/c4e377ac-8fd6-432e-b897-b5fd1732043e" />

- Kết quả cho thấy các tiến trình thuộc bộ phần mềm `TeamViewer` khởi chạy vào lúc `12:08:46 UTC+0000` (sau giai đoạn thu thập thông tin xác thực và dò quét mạng nội bộ).

### Q15: Machine:Target1 It appears the attackers also used a built-in remote access method. What IP address did they connect to?

- Mình sẽ sử dụng plugin `netscan` để điều tra những kết nối mạng: `vol2 -f target1/Target1-1dd8701f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82765be8 netscan`

<img width="1326" height="785" alt="image" src="https://github.com/user-attachments/assets/fe78c9cf-a570-414e-91f2-353eb4c91536" />

- Kết quả cho thấy tiến trình `mstsc.exe` (PID `2844`) đang duy trì phiên kết nối TCP ở trạng thái `ESTABLISHED` tới cổng RDP `3389` của máy nội bộ `10.1.1.21`:


### Q16: Machine:Target2 It appears the attacker moved latterly from the front desk machine to the security admins (Gideon) machine and dumped the passwords. What is Gideon's password?

- Sau khi di chuyển ngang sang máy `Target2` (`10.1.1.21` — `GIDEON-PC`), kẻ tấn công sử dụng `cmd.exe` (PID `416`) thực thi công cụ Windows Credentials Editor (`wce.exe`) với tham số `-w` và chuyển hướng đầu ra (`>`) vào tệp `Users\gideon\w.tmp` (mình xác nhận qua plugin `consoles` trên `target2/target2-6186fe9f.vmss`).

<img width="1027" height="702" alt="image" src="https://github.com/user-attachments/assets/c55c3d47-0d13-43d0-8623-b1811c952372" />

- Vì kết quả trích xuất từ tiến trình `lsass.exe` được ghi trực tiếp vào tệp `w.tmp` thay vì hiển thị trên màn hình console, mình dùng plugin `mftparser` của Volatility 2 để đọc bản ghi MFT và nội dung thuộc tính `$DATA` thường trú của tệp này: `vol2 -f target2/target2-6186fe9f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82730be8 mftparser | grep -i -B 5 -A 25 "w.tmp"`

<img width="1006" height="450" alt="image" src="https://github.com/user-attachments/assets/34403758-1a89-41e3-ad46-84b31adeca1d" />

- Phần dữ liệu ASCII dưới mục `$DATA` của `Users\gideon\w.tmp` hiển thị thông tin xác thực do `wce.exe -w` tự động xuất ra từ bộ nhớ của `lsass.exe` cho tài khoản miền `gideon`: `gideon\ALLSAFECYBERSEC:t76fRJhS`

### Q17: Machine:Target2 Once the attacker gained access to "Gideon," they pivoted to the AllSafeCyberSec domain controller to steal files. It appears they were successful. What password did they use?

- Mình kiểm tra lại lịch sử dòng lệnh của tiến trình `cmd.exe` (PID `416`) bằng plugin `consoles`:

<img width="1106" height="446" alt="image" src="https://github.com/user-attachments/assets/0270d3a7-266a-4b13-820c-f612bba5d2e5" />

- Kết quả cho thấy kẻ tấn công ánh xạ ổ chia sẻ `\\10.1.1.2\c$` của Domain Controller (`AD01`) sang ổ `Z:\`, di chuyển vào `z:\crownjewels` và sử dụng `rar.exe` với tham số `-hp` để nén các tệp `*.txt` thành `crownjewlez.rar`:

- Mật khẩu sử dụng trong lệnh nén với `rar.exe` là `123qwe!@#`.

### Q18: Machine:Target2 What was the name of the RAR file created by the attackers?

- Từ kết quả của plugin consoles ở Q7, mình xác định được chính xác tên file RAR mà kẻ tấn công sử dụng là `crownjewlez.rar`.

### Q19: Machine:Target2 How many files did the attacker add to the RAR archive?

- Từ lịch sử lệnh trong plugin `consoles` mình phát hiện được kẻ tấn công đã chạy `rar a -hp123!@#qwe crownjewlez.rar *.txt` bên trong thư mục `Z:\crownjewels` (tức `C:\crownjewels` trên Domain Controller `10.1.1.2`).

- Sau đó mình trích xuất trực tiếp các chuỗi Unicode UTF-16LE từ ảnh bộ nhớ `target2/target2-6186fe9f.vmss` xung quanh từ khóa `crownjewlez.rar` để xem danh sách tệp được `Rar.exe` đóng gói:`strings -el target2/target2-6186fe9f.vmss | grep -C 10 -iF "crownjewlez.rar"`.


<img width="576" height="392" alt="image" src="https://github.com/user-attachments/assets/2438d795-e631-4ca5-8672-c687e8016d38" />

- Kết quả màn hình console cho thấy `rar.exe` đã thêm tổng cộng 3 tệp `.txt` từ thư mục `Z:\crownjewels` vào kho lưu trữ `crownjewlez.rar`:

### Q20: Machine:Target2 The attacker appears to have created a scheduled task on Gideon's machine. What is the name of the file associated with the scheduled task?

- Đầu tiên mình sẽ quét danh sách các tệp tác vụ định kỳ trong ảnh bộ nhớ `target2/target2-6186fe9f.vmss` bằng plugin `filescan`: `vol2 -f target2/target2-6186fe9f.vmss --profile=Win7SP1x86_23418 --kdbg=0x82730be8 filescan | grep -i "Tasks"`

- Sau đó mình phát hiện hai tệp tác vụ bất thường được tạo bởi tiện ích `at.exe`:

<img width="1716" height="778" alt="image" src="https://github.com/user-attachments/assets/d2625975-476f-4345-be9a-89b4f5fef741" />

<img width="1657" height="772" alt="image" src="https://github.com/user-attachments/assets/b5ffe280-9eb7-4eb4-a54e-8469f482367b" />

- Sau đó mình trích xuất hai tệp này bằng `dumpfiles` và đọc nội dung cấu hình XML bên trong:

<img width="982" height="580" alt="image" src="https://github.com/user-attachments/assets/2919bc66-17f6-487e-a812-fad91682b770" />

- Nội dung cấu hình XML của tác vụ `At1` cho thấy tác vụ chạy với quyền `SYSTEM` (`HighestAvailable`) và thực thi tệp `c:\users\gideon\1.bat`.

### Q21: Machine:POS What is the malware CNC's server?

- Đầu tiên mình kiểm tra các kết nối mạng bằng plugin `netscan`: `vol2 -f pos01/POS-01-c4e8f786.vmss --profile=Win7SP1x86_23418 netscan`

<img width="1371" height="782" alt="image" src="https://github.com/user-attachments/assets/b058fec9-47bd-4ed3-9a8f-9913be226c9d" />

- Ở kết quả mình phát hiện tiến trình `iexplore.exe` (PID `3208`) thiết lập kết nối TCP bất thường ra ngoài địa chỉ IP công cộng `54.84.237.92` qua cổng `80`:

- Sau đó mình kiểm tra cây tiến trình bằng `pstree` cho thấy `iexplore.exe` (PID `3208`) không được khởi chạy từ `explorer.exe` (PID `2200`) như thao tác trình duyệt thông thường mà có tiến trình cha đã thoát (`PPID = 3324`).

<img width="935" height="197" alt="image" src="https://github.com/user-attachments/assets/e1ffaa3d-87c4-4465-b580-aa8d80fcac5d" />


- Cuối cùng mình xác minh bằng chứng tiêm mã độc bên trong `iexplore.exe` (PID `3208`) bằng plugin `malfind`: `vol2 -f pos01/POS-01-c4e8f786.vmss --profile=Win7SP1x86_23418 malfind -p 3208`

<img width="817" height="713" alt="image" src="https://github.com/user-attachments/assets/fa5fb6c1-7166-42e7-9db4-392f87103a09" />


- Kết quả phát hiện một vùng nhớ cấp phát riêng tại địa chỉ nền `0x50000` được gán quyền bất thường `PAGE_EXECUTE_READWRITE` và chứa phần đầu tiêu chuẩn của tệp thực thi Windows (`4d 5a` — `MZ`), chứng minh kẻ tấn công đã tiêm trực tiếp mã độc vào bộ nhớ của `iexplore.exe` để giao tiếp với máy chủ điều khiển (C2) `54.84.237.92`.

### Q22: Machine:POS What is the common name of the malware used to infect the POS system?

- Từ kết quả phân tích ở Q21, tiến trình `iexplore.exe` (PID `3208`) bị tiêm một tệp thực thi PE tại vùng nhớ `0x50000` và kết nối tới máy chủ C2 `54.84.237.92`. Mình tiến hành trích xuất vùng nhớ bị tiêm ra tệp nhị phân bằng plugin `malfind` và tính mã băm SHA-256:

<img width="812" height="73" alt="image" src="https://github.com/user-attachments/assets/f7538b7c-5b20-4430-ac28-ef60df768545" />

- Kết quả nhận diện thuộc họ mã độc `Dexter — một dòng mã độc POS RAM-scraper chuyên quét bộ nhớ tiến trình để thu thập dữ liệu thẻ thanh toán và gửi về máy chủ C2 qua HTTP POST.

### Q23: Machine:POS In the POS malware whitelist. What application was specific to Allsafecybersec?

- Mình sử dụng mẫu nhị phân của mã độc Dexter (`process.0x83f324d8.0x50000.dmp`) đã trích xuất từ tiến trình `iexplore.exe` (PID `3208`), lọc các chuỗi văn bản liên quan đến `allsafe`: `strings -el process.0x83f324d8.0x50000.dmp | grep -C 15 -i "allsafe" && strings process.0x83f324d8.0x50000.dmp | grep -C 15 -i "allsafe"`

<img width="1716" height="332" alt="image" src="https://github.com/user-attachments/assets/bb975585-ff7b-40e8-ad5f-d4a867804203" />


- Trong danh sách các tiến trình được mã độc lập trình cứng để loại trừ khỏi quá trình quét RAM , ngoài các tiến trình mặc định của Windows (`svchost.exe`, `iexplore.exe`, `explorer.exe`, `lsass.exe`...) còn có ứng dụng nội bộ của tổ chức Allsafecybersec là `allsafe_protector.exe`.

### Q24: Machine:POS What is the name of the file the malware was initially launched from?

- Mình tiến hành kiểm tra các chuỗi đường dẫn lưu bên trong mẫu nhị phân mã độc Dexter (`process.0x83f324d8.0x50000.dmp`) trích xuất từ tiến trình `iexplore.exe` (PID `3208`) ghi nhận hai đường dẫn thực thi liên quan:  `C:\Users\pos\Downloads\allsafe_update.exe` và `C:\Users\pos\AppData\Roaming\kdcpr\kdcpr.exe`.

- Sau đó mình quét các đối tượng tệp trong bộ nhớ trên `pos01/POS-01-c4e8f786.vmss` bằng plugin `filescan`: `vol2 -f pos01/POS-01-c4e8f786.vmss --profile=Win7SP1x86_23418 filescan | grep -iE "allsafe_update|kdcpr"`

<img width="1666" height="135" alt="image" src="https://github.com/user-attachments/assets/1be0f7ad-35ae-48d2-9bd3-6fb2c9177dcd" />

 - Kết quả tìm thấy tệp đệm tải về từ Internet Explorer (`allsafe_update[1].exe` trong `Temporary Internet Files\Low\Content.IE5\...`) cùng bản sao cài đặt `kdcpr.exe` trong `AppData\Roaming\kdcpr\`.

- Điều này xác nhận người dùng đã tải tệp giả mạo bản cập nhật `allsafe_update.exe` qua Internet Explorer vào `C:\Users\pos\Downloads\allsafe_update.exe` và khởi chạy tệp này đầu tiên. Sau khi kích hoạt, `allsafe_update.exe` tự sao chép sang `C:\Users\pos\AppData\Roaming\kdcpr\kdcpr.exe` để duy trì quyền truy cập, tiêm mã độc Dexter vào `iexplore.exe` (PID `3208`) và tự xóa tệp gốc trong `Downloads`.

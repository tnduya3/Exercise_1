# NT230 - Theory Assignment
<p align="center">
  <a href="https://www.uit.edu.vn/" title="University of Information Technology" style="border: 5;">
    <img src="https://i.imgur.com/WmMnSRt.png" alt="Trường Đại học Công nghệ Thông tin | University of Information Technology">
  </a>
</p>

# Malware Mechanisms - NT230.Q21.ANTT

## GROUP ASSIGNMENT REPORT - NT230.Q21.ANTT_G05

### Instructor
- **Dr. Phan The Duy** - *duypt@uit.edu.vn*

### Group Members

| No. | Student ID | Full Name         | Email                  |
|:---:|:---------|:------------------|:-----------------------|
| 1   | 23520394 | Trinh Nhat Duy    | 23520394@gm.uit.edu.vn |
| 2   | 23520787 | Phan Anh Khoi     | 23520787@gm.uit.edu.vn |
| 3   | 23521047 | Nguyen Nhat Nguyen| 23521047@gm.uit.edu.vn |
| 4   | 23520830 | Khieu Bao Lam     | 23520830@gm.uit.edu.vn |

---

### Execution Instructions
- For the `messageBox.exe` file, this is a simple file that displays a Message Box. Just run it directly to see the group information pop up.
(Windows)
```bash
.\messageBox.exe
```
- For the `final.exe` file, it displays a Message Box only if no Debugger or VM is detected. When executed on a normal machine, it will display the group information, but when executed in a VM or Debugger environment, it will print a text message to the screen.
(Windows) 
```bash
.\final.exe
```

### Compile final.cpp file
```bash
 g++ .\final.cpp -o .\final.exe -static -liphlpapi -ladvapi32
 ```

### Demo here: 
- <a href="https://drive.google.com/drive/folders/1KfYOdKK7tRglg8deDI7lNnY5WjMtEjNi?usp=sharing" title="">Demo URL </a>

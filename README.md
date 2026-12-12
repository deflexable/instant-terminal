# instant-terminal
Quickly install terminal for your ubuntu server with auto spawn on reboot

uses internal encryption if the terminal is served over insecure web host origin

# Troubleshooting
If node-pty failed to build on linux system then install neccessary tools:
```sh
sudo apt update
sudo apt install -y build-essential python3 make cmake pkg-config
```
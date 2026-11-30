# VHS script to generate animated demo GIF for GhostWire
# Install VHS: brew install vhs (macOS) or see https://github.com/charmbracelet/vhs
# Render: vhs demo.tape

Output demo.gif

Set Shell "zsh"
Set FontSize 15
Set FontFamily "JetBrains Mono"
Set Width 1200
Set Height 720
Set Theme "Catppuccin Mocha"
Set WindowBar "Colorful"
Set Padding 18

Hide
Type "clear"
Enter
Show

Type "gw inspect examples/sample_traffic.har"
Sleep 600ms
Enter
Sleep 3.5s

Type "gw analyze examples/sample_traffic.har -o ./my_api"
Sleep 600ms
Enter
Sleep 4s

Type "python -c 'from my_api.client import ApiClient; print(ApiClient)'"
Sleep 500ms
Enter
Sleep 2.5s

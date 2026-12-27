# XR1710G OpenWrt Flasher

Flash OpenWrt on a stock **Gemtek XR1710G** over Ethernet without opening the case or connecting a serial cable.

**[Download xr1710g_flasher.exe for Windows x64](https://github.com/YYH2913/xr1710g_flasher/releases/latest/download/xr1710g_flasher.exe)** · [All releases](https://github.com/YYH2913/xr1710g_flasher/releases)

The EXE runs without installing Python or Npcap. It opens in English. Choose Simplified Chinese on the first screen if you prefer.

## Quick start

> **Before flashing**, back up your router settings. The wizard temporarily sets the adapter to `192.168.255.2/24` and restores DHCP afterward. If you use a static IP, record it first and reapply it when finished.

1. **Connect.** Plug your PC directly into the router’s **1G LAN port**. Double-click `xr1710g_flasher.exe` and choose **Run as administrator** if prompted.
2. **Start recovery.** Select the Ethernet adapter, click **Next**, then **Start recovery**. If the firmware screen opens, skip to step 4.
3. **Restart twice, only when prompted.** Each time, unplug the router for 3 seconds and reconnect it. After the first restart, click **Power is back on** and wait for the second prompt.
4. **Flash OpenWrt.** Click **Download** or **Browse…** for the [XR1710G firmware](https://github.com/YYH2913/openwrt/releases/download/xr1710g_261211/openwrt-airoha-an7581-gemtek_xr1710g-ubi-squashfs-sysupgrade-20261211-153852.itb). Click **Flash firmware**. Keep power and Ethernet connected until the router restarts automatically, then open [192.168.1.1](http://192.168.1.1/).

<details>
<summary>Troubleshooting</summary>

- **No internet during recovery?** Download the firmware before connecting to the router, then select the local `.itb` file with **Browse…**.
- **Recovery timed out?** Check the 1G LAN cable and adapter selection, then click **Retry recovery**.
- **Exiting early?** Choose **Restore DHCP** or accept the restore prompt when closing the wizard.

</details>

<details>
<summary>Optional checks and Python instructions</summary>

## Check the executable

In PowerShell, wait for each test to finish and read its exit code.

```powershell
foreach ($option in '--selftest', '--smoke') {
    $test = Start-Process .\xr1710g_flasher.exe -ArgumentList $option -Wait -PassThru
    Write-Output "$option exit code $($test.ExitCode)"
}
```

- `--selftest` checks the embedded FIT header, length and SHA-256, then verifies the assembled boot image.
- `--smoke` switches languages and exercises all five wizard screens and the recovery prompts.

Both checks return zero on success. They leave the network configuration and router untouched. Hardware compatibility still requires a test on the target router.

## Run from source

Use Python 3.9 or later on Windows with Tkinter installed. The flashing workflow uses the Python standard library. Only the optional serial console requires `python -m pip install pyserial`.

```powershell
python xr1710g_flasher.py              # English
python xr1710g_flasher.py --lang zh    # Simplified Chinese
python xr1710g_flasher.py --selftest   # Verify the embedded images
python xr1710g_flasher.py --smoke      # Check the wizard screens
```

</details>

<details>
<summary>Recovery process and image checksums</summary>

## How recovery works

Stock U-Boot 1.6 runs `flash imgread 2048; bootm`. It reads 1 MiB into `0x81800000` and boots a legacy uImage.

During the first power cycle, the stock MultiUpgrade receiver accepts the broadcast image and writes it to the chainloader slot at `0x600000`. The image begins with a legacy uImage containing a 464-byte AArch64 environment writer. Its load and entry addresses are both `0x86000000`. The FIT begins at offset `0x2100` within the slot.

During the second power cycle, the environment writer sets `bootcmd` to the following command, saves the environment and resets the router.

```text
flash read 0x602100 0xa263a 0x81800000; bootm 0x81800000
```

The wizard derives the read length from the embedded FIT. For this release, `0xa263a` is 665,146 bytes. The router starts http-uboot 2026.07, which writes the selected OpenWrt sysupgrade image to UBI using layout `2.0` and reboots.

## Image integrity

The flasher uses the FIT from the [xr1710g_261226 slot image](https://github.com/YYH2913/http-uboot/releases/download/xr1710g_261226/xr1710g-chainloader-slot.bin). It replaces the original shim prefix with the environment writer, so the two 673,594-byte images have different hashes.

| Image | SHA-256 |
| --- | --- |
| Original release slot | `cbae75aae85df26fce4f7228e260a585ba5d0352773172805bd3b73527c27782` |
| Embedded FIT | `23f055d1da65b96a51f3283957421fb36034ae1c57fa54d541e61e0cc7cb5ec1` |
| Assembled MultiUpgrade image | `ea7759fa3b0f36322d800379469bb8233d562b40e2e0adcdef179d1cd0c9a57f` |
| Recommended OpenWrt firmware | `8c5219783907436b7209febcd5ede68a38e7ee46d7c13562dd0ceedc4f0a941c` |

</details>

## License

**XR1710G Flasher is free to use, modify and share under the [MIT License with Commons Clause 1.0](LICENSE).** You may not sell the flasher itself or charge for a product or service that derives all or a substantial part of its value from the flasher’s functionality. Include the copyright notice and the full license, including the Commons Clause, when redistributing copies.

The license applies to YYH2913’s original flasher code and documentation. The [embedded http-uboot build](https://github.com/YYH2913/http-uboot/tree/xr1710g_261226), [OpenWrt firmware](https://github.com/YYH2913/openwrt) and third-party components retain their own licenses. See [third-party notices](THIRD_PARTY_NOTICES.txt) for details.

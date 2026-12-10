/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ps5-payload-websrv loads this extension and calls main(). */
async function main() {
  return {
    mainText: "PS5 USB ISO Manager",
    secondaryText: "Open the USB and Linux recovery manager",
    onclick: async function () {
      return {
        path: window.workingDir + "/eboot.elf",
        cwd: window.workingDir,
        args: ["eboot.elf"],
        daemon: true
      };
    }
  };
}

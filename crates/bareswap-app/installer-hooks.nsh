; SPDX-License-Identifier: MIT OR Apache-2.0
; Tauri NSIS hooks (perMachine install): register / remove the SYSTEM boot
; confirmation task that resets the UEFI Boot Guard fail counter (NEW-03).

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog '"$INSTDIR\bareswap-app.exe" --register-boot-confirm'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "BareSwap could not register its boot confirmation task (exit $0). Boot Guard will bypass the hypervisor after repeated unconfirmed boots."
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog '"$SYSDIR\schtasks.exe" /Delete /TN "BareSwap\BootConfirm" /F'
  Pop $0
!macroend

; ============================================================
;  BitVault  -  password derivation + strength checker
;  Target : emu8086 (16-bit real mode, .model small)
;  Menu   : 1) Derive a password from a master phrase + site
;           2) Check the strength of a password
;           3) Exit
;
;  NOTE: the mixing routine is an EDUCATIONAL design built from
;  XOR / ROL / ADD. It is NOT real cryptography.
; ============================================================

.model small
.stack 100h

.data
; ---------- messages (every string ends with '$' for INT 21h/09h) ----------
msg_title   db 0Dh,0Ah,'======== BitVault ========',0Dh,0Ah,'$'
msg_menu    db '1. Derive a password',0Dh,0Ah
            db '2. Check password strength',0Dh,0Ah
            db '3. Exit',0Dh,0Ah
            db 'Choose (1-3): $'
msg_phrase  db 0Dh,0Ah,'Master phrase (max 32 chars, Enter to finish): $'
msg_site    db 0Dh,0Ah,'Site name (max 16 chars, Enter to finish): $'
msg_result  db 0Dh,0Ah,'Derived password: $'
msg_pwd     db 0Dh,0Ah,'Password to check (max 32 chars, Enter to finish): $'
msg_empty   db 0Dh,0Ah,'Input cannot be empty. Back to menu.',0Dh,0Ah,'$'
msg_score   db 0Dh,0Ah,'Strength score (0-100): $'
msg_verdict db 0Dh,0Ah,'Verdict: $'
msg_weak    db 'WEAK',0Dh,0Ah,'$'
msg_fair    db 'FAIR',0Dh,0Ah,'$'
msg_strong  db 'STRONG',0Dh,0Ah,'$'
msg_bye     db 0Dh,0Ah,'Goodbye!',0Dh,0Ah,'$'
newline     db 0Dh,0Ah,'$'

; ---------- buffers ----------
work_buf    db 48 dup(0)        ; master phrase (max 32) + site name (max 16)
pwd_buf     db 32 dup(0)        ; password typed for the strength checker
out_buf     db 16 dup('?'),'$'  ; the 16-character derived password

; output alphabet: exactly 64 characters, so a 6-bit value (0..63) picks one
alphabet    db 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@#'

; ---------- variables ----------
phrase_len  dw 0                ; how many characters of the phrase were typed
site_limit  dw 0                ; last allowed index for the site name
work_len    dw 0                ; phrase length + site length
emit_start  dw 0                ; round number where output characters begin
mix_total   dw 0                ; total number of mixing rounds
out_pos     dw 0                ; next free position in out_buf
pwd_len     dw 0                ; length of password being checked
score       dw 0                ; strength score
s0          dw 0                ; the four 16-bit "state words" of the mixer
s1          dw 0
s2          dw 0
s3          dw 0
hund        db 0                ; digits used when printing the score
tens        db 0
ones        db 0

.code
main proc
    mov ax, @data               ; point DS at our data segment
    mov ds, ax

; ============================================================
;  MAIN MENU
; ============================================================
main_menu:
    mov dx, offset msg_title    ; print the title
    mov ah, 09h
    int 21h
    mov dx, offset msg_menu     ; print the menu
    mov ah, 09h
    int 21h

    mov ah, 01h                 ; read ONE key (with echo); result in AL
    int 21h

    cmp al, '1'                 ; choice 1 ?
    jne not_one
    jmp derive_start            ; yes -> derive a password
not_one:
    cmp al, '2'                 ; choice 2 ?
    jne not_two
    jmp strength_start          ; yes -> check strength
not_two:
    cmp al, '3'                 ; choice 3 ?
    je exit_program             ; yes -> leave
    jmp main_menu               ; anything else -> show menu again

; ============================================================
;  EXIT
; ============================================================
exit_program:
    mov dx, offset msg_bye
    mov ah, 09h
    int 21h
    mov ah, 4Ch                 ; DOS "terminate program"
    mov al, 0                   ; return code 0
    int 21h

; ============================================================
;  OPTION 1 : DERIVE A PASSWORD
; ============================================================
derive_start:
    ; ---------- Step 1: read the master phrase (hidden with '*') ----------
    mov dx, offset msg_phrase
    mov ah, 09h
    int 21h
    mov si, 0                   ; SI = how many characters are stored so far

phrase_loop:
    mov ah, 08h                 ; read a key WITHOUT echo (hidden input)
    int 21h                     ; key is in AL
    cmp al, 0Dh                 ; Enter pressed?
    je phrase_done
    cmp al, 08h                 ; Backspace pressed?
    je phrase_back
    cmp al, 32                  ; ignore control keys (below a space)
    jl phrase_loop
    cmp si, 32                  ; phrase already 32 characters long?
    je phrase_loop              ; yes -> ignore extra keys
    mov work_buf[si], al        ; store the character in the buffer
    inc si                      ; one more character stored
    mov dl, '*'                 ; show a star instead of the real letter
    mov ah, 02h
    int 21h
    jmp phrase_loop

phrase_back:
    cmp si, 0                   ; nothing to delete?
    je phrase_loop
    dec si                      ; forget the last character
    mov dl, 08h                 ; move cursor back
    mov ah, 02h
    int 21h
    mov dl, ' '                 ; overwrite the star with a space
    mov ah, 02h
    int 21h
    mov dl, 08h                 ; move cursor back again
    mov ah, 02h
    int 21h
    jmp phrase_loop

phrase_done:
    cmp si, 0                   ; empty phrase is not allowed
    jne phrase_ok
    jmp empty_input
phrase_ok:
    mov phrase_len, si          ; remember the phrase length

    ; ---------- Step 2: read the site name (visible) ----------
    mov dx, offset msg_site
    mov ah, 09h
    int 21h
    mov ax, phrase_len          ; site may use up to 16 more slots
    add ax, 16
    mov site_limit, ax          ; site_limit = phrase_len + 16
    mov si, phrase_len          ; keep storing right AFTER the phrase

site_loop:
    mov ah, 08h                 ; read a key without echo
    int 21h
    cmp al, 0Dh                 ; Enter?
    je site_done
    cmp al, 08h                 ; Backspace?
    je site_back
    cmp al, 32                  ; ignore control keys
    jl site_loop
    cmp si, site_limit          ; site name full?
    je site_loop
    mov work_buf[si], al        ; store the character
    inc si
    mov dl, al                  ; echo the real character (site is not secret)
    mov ah, 02h
    int 21h
    jmp site_loop

site_back:
    cmp si, phrase_len          ; do not delete into the phrase!
    je site_loop
    dec si
    mov dl, 08h
    mov ah, 02h
    int 21h
    mov dl, ' '
    mov ah, 02h
    int 21h
    mov dl, 08h
    mov ah, 02h
    int 21h
    jmp site_loop

site_done:
    cmp si, phrase_len          ; empty site name is not allowed
    jne site_ok
    jmp empty_input
site_ok:
    mov work_len, si            ; work_len = phrase + site characters

    ; ---------- Step 3: prepare the mixer ----------
    mov s0, 6B43h               ; fixed starting constants for the 4 state words
    mov s1, 0A5F1h
    mov s2, 2D9Eh
    mov s3, 0C3B7h
    mov out_pos, 0              ; output starts at position 0

    mov ax, work_len            ; rounds 0..work_len-1      : feed the real characters
    add ax, 16                  ; next 16 rounds            : "finalization" (diffusion)
    mov emit_start, ax          ; rounds from here on       : also produce output chars
    add ax, 16                  ; 16 more rounds, 1 char each
    mov mix_total, ax           ; total number of rounds
    mov si, 0                   ; SI = current round number

    ; ---------- Step 4: the mixing loop ----------
mix_loop:
    cmp si, mix_total           ; all rounds finished?
    jl mix_body
    jmp mix_done
mix_body:
    cmp si, work_len            ; still inside the typed characters?
    jl use_char
    mov cx, si                  ; no -> feed the round number instead
    jmp do_round
use_char:
    mov cl, work_buf[si]        ; CL = the character
    mov ch, 0                   ; CX = character as a 16-bit number

do_round:
    mov ax, s0                  ; load the state words into registers
    mov bx, s1
    mov dx, s2
    mov di, s3

    xor ax, cx                  ; s0 = s0 XOR input
    rol ax, 1                   ; rotate s0 left by 1 bit
    add ax, bx                  ; s0 = s0 + s1

    xor bx, ax                  ; s1 = s1 XOR s0
    rol bx, 1                   ; rotate s1 left by 2 bits
    rol bx, 1
    add bx, dx                  ; s1 = s1 + s2

    xor dx, bx                  ; s2 = s2 XOR s1
    rol dx, 1                   ; rotate s2 left by 3 bits
    rol dx, 1
    rol dx, 1
    add dx, di                  ; s2 = s2 + s3

    xor di, dx                  ; s3 = s3 XOR s2
    rol di, 1                   ; rotate s3 left by 4 bits
    rol di, 1
    rol di, 1
    rol di, 1
    add di, ax                  ; s3 = s3 + s0

    xor ax, di                  ; feedback: s0 = s0 XOR s3
    add ax, 7F4Ah               ; add a round constant

    mov s0, ax                  ; save the state words back to memory
    mov s1, bx
    mov s2, dx
    mov s3, di

    cmp si, emit_start          ; time to produce an output character?
    jl no_emit

    ; ---------- Step 5: turn the state into one output character ----------
    mov ax, s0                  ; combine all 4 state words with XOR
    xor ax, s1
    xor ax, s2
    xor ax, s3
    xor al, ah                  ; fold the high byte into the low byte
    mov ah, 0                   ; clear the high byte
    and ax, 003Fh               ; keep only 6 bits -> value 0..63
    mov bx, ax                  ; BX = index into the alphabet
    mov al, alphabet[bx]        ; AL = the chosen character
    mov bx, out_pos             ; BX = where to put it
    mov out_buf[bx], al
    inc out_pos                 ; next output position

no_emit:
    inc si                      ; next round
    jmp mix_loop

    ; ---------- Step 6: show the result ----------
mix_done:
    mov dx, offset msg_result
    mov ah, 09h
    int 21h
    mov dx, offset out_buf      ; out_buf already ends with '$'
    mov ah, 09h
    int 21h
    mov dx, offset newline
    mov ah, 09h
    int 21h
    jmp main_menu

; ============================================================
;  OPTION 2 : CHECK PASSWORD STRENGTH
; ============================================================
strength_start:
    ; ---------- Step 1: read the password (hidden with '*') ----------
    mov dx, offset msg_pwd
    mov ah, 09h
    int 21h
    mov si, 0                   ; SI = characters stored so far

pwd_loop:
    mov ah, 08h                 ; read key without echo
    int 21h
    cmp al, 0Dh                 ; Enter?
    je pwd_done
    cmp al, 08h                 ; Backspace?
    je pwd_back
    cmp al, 32                  ; ignore control keys
    jl pwd_loop
    cmp si, 32                  ; buffer full?
    je pwd_loop
    mov pwd_buf[si], al         ; store the character
    inc si
    mov dl, '*'                 ; show a star
    mov ah, 02h
    int 21h
    jmp pwd_loop

pwd_back:
    cmp si, 0
    je pwd_loop
    dec si
    mov dl, 08h
    mov ah, 02h
    int 21h
    mov dl, ' '
    mov ah, 02h
    int 21h
    mov dl, 08h
    mov ah, 02h
    int 21h
    jmp pwd_loop

pwd_done:
    cmp si, 0                   ; empty password is not allowed
    jne pwd_ok
    jmp empty_input
pwd_ok:
    mov pwd_len, si             ; remember the length

    ; ---------- Step 2: scan every character ----------
    ; BL = class bitmask : bit0 lowercase, bit1 uppercase, bit2 digit, bit3 symbol
    ; BH = number of "same as previous character" repeats
    ; CH = previous character
    mov bx, 0                   ; mask = 0, repeats = 0
    mov cx, 0                   ; previous character = none
    mov si, 0

scan_loop:
    cmp si, pwd_len             ; scanned everything?
    jl scan_body
    jmp scan_done
scan_body:
    mov al, pwd_buf[si]         ; AL = current character

    cmp al, ch                  ; same as the previous one?
    jne no_repeat
    inc bh                      ; count a repeat
no_repeat:
    mov ch, al                  ; current becomes "previous"

    cmp al, 'a'                 ; lowercase letter? ('a'..'z')
    jl not_lower
    cmp al, 'z'
    jg not_lower
    or bl, 01h                  ; set bit 0
    jmp next_char
not_lower:
    cmp al, 'A'                 ; uppercase letter? ('A'..'Z')
    jl not_upper
    cmp al, 'Z'
    jg not_upper
    or bl, 02h                  ; set bit 1
    jmp next_char
not_upper:
    cmp al, '0'                 ; digit? ('0'..'9')
    jl not_digit
    cmp al, '9'
    jg not_digit
    or bl, 04h                  ; set bit 2
    jmp next_char
not_digit:
    or bl, 08h                  ; anything else counts as a symbol: set bit 3
next_char:
    inc si
    jmp scan_loop

    ; ---------- Step 3: count how many classes were used ----------
scan_done:
    mov dl, 0                   ; DL = number of classes found
    mov al, bl                  ; AL = copy of the mask
    mov cx, 4                   ; test 4 bits
count_loop:
    mov ah, al                  ; look at the lowest bit of the mask
    and ah, 01h
    cmp ah, 01h
    jne bit_clear
    inc dl                      ; this class is present
bit_clear:
    shr al, 1                   ; move the next bit into position
    loop count_loop

    ; ---------- Step 4: compute the score ----------
    mov ax, 0                   ; AX = score

    mov cx, pwd_len             ; 3 points per character, at most 20 characters
    cmp cx, 20
    jle len_cap_ok
    mov cx, 20
len_cap_ok:
len_loop:
    add ax, 3                   ; (password is never empty, so CX >= 1)
    loop len_loop

    mov cl, dl                  ; 10 points per character class used
    mov ch, 0                   ; (at least 1 class always exists, so CX >= 1)
class_loop:
    add ax, 10
    loop class_loop

    mov cl, bh                  ; minus 5 points for every repeated character
    mov ch, 0
    cmp cx, 0                   ; no repeats? skip the penalty
    je no_penalty
pen_loop:
    sub ax, 5
    loop pen_loop
no_penalty:

    cmp ax, 0                   ; score must not go below 0
    jge score_ok
    mov ax, 0
score_ok:
    mov score, ax               ; save the final score (0..100)

    ; ---------- Step 5: print the score as a decimal number ----------
    mov dx, offset msg_score
    mov ah, 09h
    int 21h
    mov ax, score               ; DOS changed AL while printing, so reload the score

    mov bx, 0                   ; BX = hundreds digit
hund_loop:
    cmp ax, 100                 ; subtract 100 as many times as possible
    jl hund_done
    sub ax, 100
    inc bx
    jmp hund_loop
hund_done:
    mov cx, 0                   ; CX = tens digit
tens_loop:
    cmp ax, 10                  ; subtract 10 as many times as possible
    jl tens_done
    sub ax, 10
    inc cx
    jmp tens_loop
tens_done:
    mov hund, bl                ; store the three digits
    mov tens, cl
    mov ones, al                ; what is left in AX is the ones digit

    cmp hund, 0                 ; print hundreds only if not zero
    je skip_hund
    mov dl, hund
    add dl, '0'                 ; turn number into its ASCII digit
    mov ah, 02h
    int 21h
skip_hund:
    cmp hund, 0                 ; print tens if hundreds exist or tens not zero
    jne print_tens
    cmp tens, 0
    je skip_tens
print_tens:
    mov dl, tens
    add dl, '0'
    mov ah, 02h
    int 21h
skip_tens:
    mov dl, ones                ; ones digit is always printed
    add dl, '0'
    mov ah, 02h
    int 21h

    ; ---------- Step 6: print the verdict ----------
    mov dx, offset msg_verdict
    mov ah, 09h
    int 21h

    cmp score, 40               ; below 40  -> WEAK
    jl show_weak
    cmp score, 70               ; below 70  -> FAIR
    jl show_fair
    mov dx, offset msg_strong   ; 70 or more -> STRONG
    jmp show_verdict
show_weak:
    mov dx, offset msg_weak
    jmp show_verdict
show_fair:
    mov dx, offset msg_fair
show_verdict:
    mov ah, 09h
    int 21h
    jmp main_menu










empty_input:
    mov dx, offset msg_empty
    mov ah, 09h
    int 21h
    jmp main_menu

main endp
end main
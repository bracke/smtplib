--  Smtplib.Authentication.Mechanisms -- body. All cryptography is delegated to
--  cryptolib; every secret-derived working buffer is scrubbed after use.

with Ada.Streams;

with CryptoLib.Constant_Time;
with CryptoLib.Hashes;
with CryptoLib.Macs;

with Smtplib.Internal.Codecs.Base64;
with Smtplib.Internal.Secrets;

package body Smtplib.Authentication.Mechanisms is

   package B64 renames Smtplib.Internal.Codecs.Base64;
   package Sec renames Smtplib.Internal.Secrets;

   subtype SE is Ada.Streams.Stream_Element;
   subtype SEA is Ada.Streams.Stream_Element_Array;

   use type Ada.Streams.Stream_Element;
   use type Ada.Streams.Stream_Element_Array;

   NUL  : constant Character := Character'Val (0);
   SOH  : constant Character := Character'Val (1);  --  ^A kv separator

   Nonce_Alphabet : constant String :=
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

   ---------------------------------------------------------------------------
   --  Octet / Stream_Element / String conversions
   ---------------------------------------------------------------------------

   use type Ada.Streams.Stream_Element_Offset;

   function To_Sea (Data : Octet_Array) return SEA is
      R : SEA (1 .. Ada.Streams.Stream_Element_Offset (Data'Length));
      J : Ada.Streams.Stream_Element_Offset := 1;
   begin
      for O of Data loop
         R (J) := SE (O);
         J := J + 1;
      end loop;
      return R;
   end To_Sea;

   function To_Sea (Text : String) return SEA is
      R : SEA (1 .. Ada.Streams.Stream_Element_Offset (Text'Length));
      J : Ada.Streams.Stream_Element_Offset := 1;
   begin
      for C of Text loop
         R (J) := SE (Character'Pos (C));
         J := J + 1;
      end loop;
      return R;
   end To_Sea;

   function Str (Data : Octet_Array) return String is
      R : String (1 .. Data'Length);
      J : Positive := 1;
   begin
      for O of Data loop
         R (J) := Character'Val (Natural (O));
         J := J + 1;
      end loop;
      return R;
   end Str;

   function Bytes_Of (Text : String) return Octet_Array is
      R : Octet_Array (1 .. Text'Length);
      J : Positive := 1;
   begin
      for C of Text loop
         R (J) := Octet (Character'Pos (C));
         J := J + 1;
      end loop;
      return R;
   end Bytes_Of;

   function Digest_Octets
     (D : CryptoLib.Hashes.SHA256_Digest) return Octet_Array
   is
      R : Octet_Array (1 .. 32);
   begin
      for I in 1 .. 32 loop
         R (I) := Octet (D (I));
      end loop;
      return R;
   end Digest_Octets;

   --  A SHA-256 digest as a Stream_Element_Array, so it can be re-hashed or
   --  re-keyed without a detour through Octet_Array.
   function Sea_Of (D : CryptoLib.Hashes.SHA256_Digest) return SEA is
      R : SEA (1 .. 32);
      J : Ada.Streams.Stream_Element_Offset := 1;
   begin
      for E of D loop
         R (J) := E;
         J := J + 1;
      end loop;
      return R;
   end Sea_Of;

   ---------------------------------------------------------------------------
   --  Message helpers
   ---------------------------------------------------------------------------

   function Msg (Text : String) return Sasl_Message is (To_Message (Text));

   ---------------------------------------------------------------------------
   --  Non-exception natural parser and single-char SCRAM attribute reader
   ---------------------------------------------------------------------------

   procedure Parse_Nat (Text : String; Value : out Natural; Ok : out Boolean) is
   begin
      Value := 0;
      Ok := Text'Length > 0;
      for C of Text loop
         if C in '0' .. '9' and then Value <= (Natural'Last - 9) / 10 then
            Value := Value * 10 + (Character'Pos (C) - Character'Pos ('0'));
         else
            Ok := False;
            return;
         end if;
      end loop;
   end Parse_Nat;

   --  The value of a single-character SCRAM attribute (for example 'r', 's',
   --  'i', 'v') in a comma-separated message; Found reports presence.
   procedure Attr
     (Message : String;
      Name    : Character;
      Value   : out String;
      Last    : out Natural;
      Found   : out Boolean)
   is
      I     : Natural := Message'First;
      Start : Natural;
   begin
      Value := [others => ' '];
      Last := Value'First - 1;
      Found := False;
      while I <= Message'Last loop
         Start := I;
         while I <= Message'Last and then Message (I) /= ',' loop
            I := I + 1;
         end loop;
         --  part is Message (Start .. I - 1)
         if I - 1 >= Start + 1
           and then Message (Start) = Name
           and then Message (Start + 1) = '='
         then
            declare
               V : constant String := Message (Start + 2 .. I - 1);
            begin
               if V'Length <= Value'Length then
                  Value (Value'First .. Value'First + V'Length - 1) := V;
                  Last := Value'First + V'Length - 1;
                  Found := True;
                  return;
               end if;
            end;
         end if;
         I := I + 1;  --  skip the comma
      end loop;
   end Attr;

   --  Minimal SCRAM value escaping for the username: '=' -> "=3D", ',' -> "=2C".
   function Scram_Escape (S : String) return String is
      R   : String (1 .. S'Length * 3);
      Len : Natural := 0;
   begin
      for C of S loop
         if C = '=' then
            R (Len + 1 .. Len + 3) := "=3D";
            Len := Len + 3;
         elsif C = ',' then
            R (Len + 1 .. Len + 3) := "=2C";
            Len := Len + 3;
         else
            Len := Len + 1;
            R (Len) := C;
         end if;
      end loop;
      return R (1 .. Len);
   end Scram_Escape;

   ---------------------------------------------------------------------------
   --  Nonce generation
   ---------------------------------------------------------------------------

   function Make_Nonce
     (Random : in out Smtplib.Extensions.Random_Source'Class;
      Length : Positive := 24) return String
   is
      Raw : Octet_Array (1 .. Length);
      R   : String (1 .. Length);
   begin
      Smtplib.Extensions.Fill (Random, Raw);
      for I in 1 .. Length loop
         R (I) :=
           Nonce_Alphabet
             (Nonce_Alphabet'First + Natural (Raw (I)) mod Nonce_Alphabet'Length);
      end loop;
      return R;
   end Make_Nonce;

   ---------------------------------------------------------------------------
   --  PLAIN
   ---------------------------------------------------------------------------

   procedure Init (Mechanism : out Plain_Mechanism) is
   begin
      Mechanism.Ready := True;
   end Init;

   overriding procedure Begin_Auth
     (Mechanism   : in out Plain_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean)
   is
      pragma Unreferenced (Mechanism);
      Authcid : constant String :=
        (if Has_Username (Cred) then Username (Cred) else "");
      Az      : constant String :=
        (if Has_Authzid (Cred) then Authzid (Cred) else "");
      PW_Len  : constant Natural := Password_Length (Cred);
      PW      : Octet_Array (1 .. Natural'Max (PW_Len, 1)) := [others => 0];
      Last    : Natural;
   begin
      Read_Password (Cred, PW, Last);
      declare
         Prefix : constant String := Az & NUL & Authcid & NUL;
         Bytes  : Octet_Array (1 .. Prefix'Length + PW_Len);
      begin
         for I in 0 .. Prefix'Length - 1 loop
            Bytes (1 + I) := Octet (Character'Pos (Prefix (Prefix'First + I)));
         end loop;
         for I in 0 .. PW_Len - 1 loop
            Bytes (Prefix'Length + 1 + I) := PW (1 + I);
         end loop;
         Output := To_Message (Bytes);
         Sec.Wipe (Bytes);
      end;
      Sec.Wipe (PW);
      Has_Initial := True;
   end Begin_Auth;

   overriding procedure Step
     (Mechanism : in out Plain_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action)
   is
      pragma Unreferenced (Mechanism, Cred, Challenge);
   begin
      Output := Empty_Message;
      Action := Cancel_Auth;
   end Step;

   ---------------------------------------------------------------------------
   --  LOGIN
   ---------------------------------------------------------------------------

   procedure Init (Mechanism : out Login_Mechanism) is
   begin
      Mechanism.Round := Round_User;
   end Init;

   overriding procedure Begin_Auth
     (Mechanism   : in out Login_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean)
   is
      pragma Unreferenced (Cred);
   begin
      Mechanism.Round := Round_User;
      Output := Empty_Message;
      Has_Initial := False;
   end Begin_Auth;

   overriding procedure Step
     (Mechanism : in out Login_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action)
   is
      pragma Unreferenced (Challenge);
   begin
      case Mechanism.Round is
         when Round_User =>
            Output :=
              To_Message
                (if Has_Username (Cred) then Username (Cred) else "");
            Mechanism.Round := Round_Pass;
            Action := Send_Response;
         when Round_Pass =>
            declare
               PW_Len : constant Natural := Password_Length (Cred);
               PW     : Octet_Array (1 .. Natural'Max (PW_Len, 1)) :=
                 [others => 0];
               Last   : Natural;
            begin
               Read_Password (Cred, PW, Last);
               Output := To_Message (PW (1 .. PW_Len));
               Sec.Wipe (PW);
            end;
            Mechanism.Round := Round_Done;
            Action := Send_Response;
         when Round_Done =>
            Output := Empty_Message;
            Action := Cancel_Auth;
      end case;
   end Step;

   ---------------------------------------------------------------------------
   --  SCRAM-SHA-256 / -PLUS
   ---------------------------------------------------------------------------

   procedure Init_Scram
     (Mechanism    : out Scram_Mechanism;
      Client_Nonce : String) is
   begin
      Mechanism.State := Scram_Start;
      Mechanism.Is_Plus := False;
      Mechanism.Nonce := Nonce_Text.Of_String (Client_Nonce);
      Mechanism.Cb_Type := Cb_Type_Text.Empty;
      Mechanism.Cb_Len := 0;
      Mechanism.Cb_Data := [others => 0];
      Mechanism.Server_Sig := [others => 0];
   end Init_Scram;

   procedure Init_Scram_Plus
     (Mechanism    : out Scram_Mechanism;
      Client_Nonce : String;
      Cb_Type      : String;
      Cb_Data      : Smtplib.Octet_Array) is
   begin
      Mechanism.State := Scram_Start;
      Mechanism.Is_Plus := True;
      Mechanism.Nonce := Nonce_Text.Of_String (Client_Nonce);
      Mechanism.Cb_Type := Cb_Type_Text.Of_String (Cb_Type);
      Mechanism.Cb_Len := Cb_Data'Length;
      Mechanism.Cb_Data := [others => 0];
      Mechanism.Server_Sig := [others => 0];
      for I in 0 .. Cb_Data'Length - 1 loop
         Mechanism.Cb_Data (1 + I) := Cb_Data (Cb_Data'First + I);
      end loop;
   end Init_Scram_Plus;

   --  The GS2 header for this mechanism, given the credentials' authzid.
   function Gs2_Header
     (Mechanism : Scram_Mechanism; Cred : Credentials) return String
   is
      Flag : constant String :=
        (if Mechanism.Is_Plus
         then "p=" & Cb_Type_Text.To_String (Mechanism.Cb_Type)
         else "n");
      Az   : constant String :=
        (if Has_Authzid (Cred) then "a=" & Scram_Escape (Authzid (Cred))
         else "");
   begin
      return Flag & "," & Az & ",";
   end Gs2_Header;

   overriding procedure Begin_Auth
     (Mechanism   : in out Scram_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean)
   is
      Authcid   : constant String :=
        (if Has_Username (Cred) then Username (Cred) else "");
      Bare      : constant String :=
        "n=" & Scram_Escape (Authcid) & ",r="
        & Nonce_Text.To_String (Mechanism.Nonce);
   begin
      Output := Msg (Gs2_Header (Mechanism, Cred) & Bare);
      Has_Initial := True;
      Mechanism.State := Scram_Sent_First;
   end Begin_Auth;

   overriding procedure Step
     (Mechanism : in out Scram_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action)
   is
      Server_First : constant String := Str (Challenge);

      procedure Xor_Into
        (Target : out Octet_Array; A, B : CryptoLib.Hashes.SHA256_Digest) is
      begin
         for I in 1 .. 32 loop
            Target (Target'First + I - 1) := Octet (A (I)) xor Octet (B (I));
         end loop;
      end Xor_Into;

   begin
      case Mechanism.State is
         when Scram_Sent_First =>
            declare
               R_Val, S_Val, I_Val : String (1 .. 512);
               R_Last, S_Last, I_Last : Natural;
               R_Ok, S_Ok, I_Ok : Boolean;
               Iters : Natural;
               Iters_Ok : Boolean;
            begin
               Attr (Server_First, 'r', R_Val, R_Last, R_Ok);
               Attr (Server_First, 's', S_Val, S_Last, S_Ok);
               Attr (Server_First, 'i', I_Val, I_Last, I_Ok);

               if not (R_Ok and then S_Ok and then I_Ok) then
                  Mechanism.State := Scram_Failed;
                  Output := Empty_Message;
                  Action := Cancel_Auth;
                  return;
               end if;
               Parse_Nat (I_Val (I_Val'First .. I_Last), Iters, Iters_Ok);
               declare
                  Combined_Nonce : constant String :=
                    R_Val (R_Val'First .. R_Last);
                  Client_Nonce   : constant String :=
                    Nonce_Text.To_String (Mechanism.Nonce);
                  Salt_B64       : constant String :=
                    S_Val (S_Val'First .. S_Last);
               begin
                  --  The combined nonce must extend our client nonce, and the
                  --  iteration count must be a positive number.
                  if not Iters_Ok or else Iters = 0
                    or else Combined_Nonce'Length < Client_Nonce'Length
                    or else Combined_Nonce
                              (Combined_Nonce'First
                               .. Combined_Nonce'First + Client_Nonce'Length - 1)
                            /= Client_Nonce
                    or else not B64.Is_Valid (Salt_B64)
                  then
                     Mechanism.State := Scram_Failed;
                     Output := Empty_Message;
                     Action := Cancel_Auth;
                     return;
                  end if;

                  declare
                     Salt      : constant Octet_Array := B64.Decode (Salt_B64);
                     Authcid   : constant String :=
                       (if Has_Username (Cred) then Username (Cred) else "");
                     Bare      : constant String :=
                       "n=" & Scram_Escape (Authcid) & ",r=" & Client_Nonce;
                     Gs2       : constant String := Gs2_Header (Mechanism, Cred);
                     Cbind_In  : constant Octet_Array :=
                       Bytes_Of (Gs2)
                       & Mechanism.Cb_Data (1 .. Mechanism.Cb_Len);
                     C_Field   : constant String := B64.Encode (Cbind_In);
                     Final_Bare : constant String :=
                       "c=" & C_Field & ",r=" & Combined_Nonce;
                     Auth_Msg  : constant String :=
                       Bare & "," & Server_First & "," & Final_Bare;

                     PW_Len : constant Natural := Password_Length (Cred);
                     PW     : Octet_Array (1 .. Natural'Max (PW_Len, 1)) :=
                       [others => 0];
                     PW_Last : Natural;
                  begin
                     Read_Password (Cred, PW, PW_Last);
                     declare
                        Salted : constant SEA :=
                          CryptoLib.Macs.PBKDF2_HMAC_SHA256
                            (Password_Data => To_Sea (PW (1 .. PW_Len)),
                             Salt_Data     => To_Sea (Salt),
                             Iterations    => Iters,
                             Output_Length => 32);
                        Client_Key : constant CryptoLib.Hashes.SHA256_Digest :=
                          CryptoLib.Macs.HMAC_SHA256
                            (Salted, To_Sea ("Client Key"));
                        Stored_Key : constant CryptoLib.Hashes.SHA256_Digest :=
                          CryptoLib.Hashes.SHA256 (Sea_Of (Client_Key));
                        Client_Sig : constant CryptoLib.Hashes.SHA256_Digest :=
                          CryptoLib.Macs.HMAC_SHA256
                            (Sea_Of (Stored_Key), To_Sea (Auth_Msg));
                        Server_Key : constant CryptoLib.Hashes.SHA256_Digest :=
                          CryptoLib.Macs.HMAC_SHA256
                            (Salted, To_Sea ("Server Key"));
                        Server_Sig : constant CryptoLib.Hashes.SHA256_Digest :=
                          CryptoLib.Macs.HMAC_SHA256
                            (Sea_Of (Server_Key), To_Sea (Auth_Msg));
                        Proof : Octet_Array (1 .. 32);
                     begin
                        Xor_Into (Proof, Client_Key, Client_Sig);
                        Mechanism.Server_Sig := Digest_Octets (Server_Sig);
                        Output :=
                          Msg (Final_Bare & ",p=" & B64.Encode (Proof));
                        Sec.Wipe (Proof);
                     end;
                     Sec.Wipe (PW);
                  end;
               end;
               Mechanism.State := Scram_Sent_Final;
               Action := Send_Response;
            end;

         when Scram_Sent_Final =>
            declare
               V_Val : String (1 .. 512);
               V_Last : Natural;
               V_Ok : Boolean;
            begin
               Attr (Server_First, 'v', V_Val, V_Last, V_Ok);
               if V_Ok
                 and then B64.Is_Valid (V_Val (V_Val'First .. V_Last))
                 and then
                   CryptoLib.Constant_Time.Equal
                     (To_Sea (B64.Decode (V_Val (V_Val'First .. V_Last))),
                      To_Sea (Mechanism.Server_Sig))
               then
                  Mechanism.State := Scram_Verified;
                  Output := Empty_Message;
                  Action := Send_Empty_Response;
               else
                  Mechanism.State := Scram_Failed;
                  Output := Empty_Message;
                  Action := Cancel_Auth;
               end if;
            end;

         when others =>
            Output := Empty_Message;
            Action := Cancel_Auth;
      end case;
   end Step;

   ---------------------------------------------------------------------------
   --  XOAUTH2
   ---------------------------------------------------------------------------

   procedure Init (Mechanism : out Xoauth2_Mechanism) is
   begin
      Mechanism.Sent := False;
   end Init;

   overriding procedure Begin_Auth
     (Mechanism   : in out Xoauth2_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean)
   is
      User    : constant String :=
        (if Has_Username (Cred) then Username (Cred) else "");
      Tk_Len  : constant Natural := Token_Length (Cred);
      Tk      : Octet_Array (1 .. Natural'Max (Tk_Len, 1)) := [others => 0];
      Last    : Natural;
   begin
      Read_Token (Cred, Tk, Last);
      Output :=
        To_Message
          ("user=" & User & SOH & "auth=Bearer " & Str (Tk (1 .. Tk_Len))
           & SOH & SOH);
      Sec.Wipe (Tk);
      Mechanism.Sent := True;
      Has_Initial := True;
   end Begin_Auth;

   overriding procedure Step
     (Mechanism : in out Xoauth2_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action)
   is
      pragma Unreferenced (Mechanism, Cred, Challenge);
   begin
      --  A 334 here carries the server error JSON; the client answers with an
      --  empty response and the server then issues the final failure reply.
      Output := Empty_Message;
      Action := Send_Empty_Response;
   end Step;

   ---------------------------------------------------------------------------
   --  OAUTHBEARER
   ---------------------------------------------------------------------------

   procedure Init_Oauthbearer
     (Mechanism : out Oauthbearer_Mechanism;
      Host      : String := "";
      Port      : Natural := 0) is
   begin
      Mechanism.Sent := False;
      Mechanism.Port := Port;
      Mechanism.Host := Id_Text.Clamp (Host);
   end Init_Oauthbearer;

   overriding procedure Begin_Auth
     (Mechanism   : in out Oauthbearer_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean)
   is
      User   : constant String :=
        (if Has_Username (Cred) then Username (Cred) else "");
      Host   : constant String := Id_Text.To_String (Mechanism.Host);
      Tk_Len : constant Natural := Token_Length (Cred);
      Tk     : Octet_Array (1 .. Natural'Max (Tk_Len, 1)) := [others => 0];
      Last   : Natural;

      function Port_Image return String is
         S : constant String := Mechanism.Port'Image;
      begin
         return S (S'First + 1 .. S'Last);  --  drop the leading space
      end Port_Image;

      Gs2  : constant String := "n," & (if User = "" then "" else "a=" & User) & ",";
      Host_Field : constant String :=
        (if Host = "" then "" else "host=" & Host & SOH);
      Port_Field : constant String :=
        (if Mechanism.Port = 0 then "" else "port=" & Port_Image & SOH);
   begin
      Read_Token (Cred, Tk, Last);
      Output :=
        To_Message
          (Gs2 & SOH & Host_Field & Port_Field
           & "auth=Bearer " & Str (Tk (1 .. Tk_Len)) & SOH & SOH);
      Sec.Wipe (Tk);
      Mechanism.Sent := True;
      Has_Initial := True;
   end Begin_Auth;

   overriding procedure Step
     (Mechanism : in out Oauthbearer_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action)
   is
      pragma Unreferenced (Mechanism, Cred, Challenge);
   begin
      Output := Empty_Message;
      Action := Send_Empty_Response;
   end Step;

   ---------------------------------------------------------------------------
   --  CRAM-MD5 (HMAC-MD5 built over cryptolib's MD5 primitive)
   ---------------------------------------------------------------------------

   function Hmac_Md5 (Key, Message : SEA) return CryptoLib.Hashes.MD5_Digest is
      Block : constant Ada.Streams.Stream_Element_Offset := 64;
      K0    : SEA (1 .. Block) := [others => 0];
      Ipad  : SEA (1 .. Block);
      Opad  : SEA (1 .. Block);
      J     : Ada.Streams.Stream_Element_Offset := 1;
   begin
      if Key'Length > Block then
         for E of CryptoLib.Hashes.MD5 (Key) loop
            K0 (J) := E;
            J := J + 1;
         end loop;
      else
         for E of Key loop
            K0 (J) := E;
            J := J + 1;
         end loop;
      end if;
      for I in K0'Range loop
         Ipad (I) := K0 (I) xor 16#36#;
         Opad (I) := K0 (I) xor 16#5C#;
      end loop;
      declare
         Inner     : constant CryptoLib.Hashes.MD5_Digest :=
           CryptoLib.Hashes.MD5 (Ipad & Message);
         Inner_Sea : SEA (1 .. 16);
         K         : Ada.Streams.Stream_Element_Offset := 1;
      begin
         for E of Inner loop
            Inner_Sea (K) := E;
            K := K + 1;
         end loop;
         return CryptoLib.Hashes.MD5 (Opad & Inner_Sea);
      end;
   end Hmac_Md5;

   function Hex_Lower (D : CryptoLib.Hashes.MD5_Digest) return String is
      Digits_Set : constant String := "0123456789abcdef";
      R          : String (1 .. 32);
   begin
      for I in 0 .. 15 loop
         R (1 + I * 2) :=
           Digits_Set (Digits_Set'First + Natural (D (D'First + I)) / 16);
         R (2 + I * 2) :=
           Digits_Set (Digits_Set'First + Natural (D (D'First + I)) mod 16);
      end loop;
      return R;
   end Hex_Lower;

   procedure Init (Mechanism : out Cram_Md5_Mechanism) is
   begin
      Mechanism.Ready := True;
   end Init;

   overriding procedure Begin_Auth
     (Mechanism   : in out Cram_Md5_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean)
   is
      pragma Unreferenced (Mechanism, Cred);
   begin
      Output := Empty_Message;
      Has_Initial := False;
   end Begin_Auth;

   overriding procedure Step
     (Mechanism : in out Cram_Md5_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action)
   is
      pragma Unreferenced (Mechanism);
      User    : constant String :=
        (if Has_Username (Cred) then Username (Cred) else "");
      PW_Len  : constant Natural := Password_Length (Cred);
      PW      : Octet_Array (1 .. Natural'Max (PW_Len, 1)) := [others => 0];
      Last    : Natural;
   begin
      Read_Password (Cred, PW, Last);
      declare
         Digest : constant CryptoLib.Hashes.MD5_Digest :=
           Hmac_Md5 (To_Sea (PW (1 .. PW_Len)), To_Sea (Challenge));
      begin
         Output := To_Message (User & " " & Hex_Lower (Digest));
      end;
      Sec.Wipe (PW);
      Action := Send_Response;
   end Step;

end Smtplib.Authentication.Mechanisms;

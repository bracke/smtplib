--  Smtplib.Proxies -- body: bounded HTTP CONNECT and SOCKS5 tunnel negotiators.

with Smtplib.Internal.Codecs.Base64;

package body Smtplib.Proxies is

   package Conns renames Smtplib.Network.Connections;
   package B64 renames Smtplib.Internal.Codecs.Base64;

   use type Conns.Read_Status;
   use type Conns.Write_Status;
   use type Network.Connection_Security;

   CR : constant Octet := 13;
   LF : constant Octet := 10;

   ---------------------------------------------------------------------------
   --  Octet / text helpers
   ---------------------------------------------------------------------------

   function To_Octets (S : String) return Octet_Array is
      Result : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Result (Result'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Result;
   end To_Octets;

   function To_String (Data : Octet_Array) return String is
      Result : String (1 .. Data'Length);
   begin
      for I in 0 .. Data'Length - 1 loop
         Result (Result'First + I) :=
           Character'Val (Natural (Data (Data'First + I)));
      end loop;
      return Result;
   end To_String;

   --  A Port_Number as decimal text without a leading space.
   function Port_Image (P : Port_Number) return String is
      Raw : constant String := Port_Number'Image (P);
   begin
      return Raw (Raw'First + 1 .. Raw'Last);
   end Port_Image;

   --  A Natural as decimal text without a leading space.
   function Nat_Image (N : Natural) return String is
      Raw : constant String := Natural'Image (N);
   begin
      return Raw (Raw'First + 1 .. Raw'Last);
   end Nat_Image;

   --  A structured, credential-free proxy-domain error.
   function Proxy_Error
     (Kind        : Errors.Error_Kind;
      Message_Key : String;
      Context     : String := "") return Errors.Error is
     (Errors.Make
        (Kind        => Kind,
         Domain      => Errors.Proxy_Domain,
         Phase       => Errors.Proxy_Phase,
         Message_Key => Message_Key,
         Context     => Context));

   function Failed
     (Outcome : Tunnel_Outcome; Err : Errors.Error) return Tunnel_Result is
     (Established => False,
      The_Outcome => Outcome,
      Err         => Err,
      Notes       => Smtplib.Results.No_Warnings);

   function Ok_Result return Tunnel_Result is
      R : Tunnel_Result;
   begin
      R.Established := True;
      R.The_Outcome := Tunnel_Established;
      return R;
   end Ok_Result;

   ---------------------------------------------------------------------------
   --  Transport helpers over a Connection'Class
   ---------------------------------------------------------------------------

   procedure Write_Bytes
     (Conn : in out Conns.Connection'Class;
      Data : Octet_Array;
      Ok   : out Boolean)
   is
      WR : Conns.Write_Result;
   begin
      Conn.Write_All (Data, WR);
      Ok := WR.Status = Conns.Fully_Written;
   end Write_Bytes;

   --  Read exactly Count octets into Into (Into'First .. Into'First + Count-1).
   --  Ok is true only when every octet arrived; any short read, timeout,
   --  cancellation, end of stream, or failure leaves Ok false.
   procedure Read_Exact
     (Conn  : in out Conns.Connection'Class;
      Into  : out Octet_Array;
      Count : Natural;
      Ok    : out Boolean)
   is
      Got  : Natural := 0;
      Last : Natural;
      RS   : Conns.Read_Status;
   begin
      Into := [others => 0];
      Ok := False;
      if Count = 0 then
         Ok := True;
         return;
      end if;
      if Count > Into'Length then
         return;
      end if;
      while Got < Count loop
         declare
            First_Ix : constant Positive := Into'First + Got;
            Last_Ix  : constant Positive := Into'First + Count - 1;
         begin
            Conn.Read (Into (First_Ix .. Last_Ix), Last, RS);
            if RS = Conns.Received and then Last >= First_Ix then
               Got := Got + (Last - First_Ix + 1);
            else
               return;
            end if;
         end;
      end loop;
      Ok := True;
   end Read_Exact;

   --  Read an HTTP response up to and including the blank line (CRLFCRLF),
   --  bounded by Buf'Length. Complete is true only when the terminator was seen
   --  within bounds; Overflow is true when the bound was crossed first.
   procedure Read_Http_Response
     (Conn     : in out Conns.Connection'Class;
      Buf      : out Octet_Array;
      Len      : out Natural;
      Complete : out Boolean;
      Overflow : out Boolean)
   is
      Chunk : Octet_Array (1 .. 256);
      Last  : Natural;
      RS    : Conns.Read_Status;
   begin
      Buf := [others => 0];
      Len := 0;
      Complete := False;
      Overflow := False;
      loop
         Conn.Read (Chunk, Last, RS);
         if RS /= Conns.Received or else Last < Chunk'First then
            return;   --  transport ended before a complete response
         end if;
         for I in Chunk'First .. Last loop
            if Len >= Buf'Length then
               Overflow := True;
               return;
            end if;
            Len := Len + 1;
            Buf (Len) := Chunk (I);
            if Len >= 4
              and then Buf (Len - 3) = CR and then Buf (Len - 2) = LF
              and then Buf (Len - 1) = CR and then Buf (Len) = LF
            then
               Complete := True;
               return;
            end if;
         end loop;
      end loop;
   end Read_Http_Response;

   ---------------------------------------------------------------------------
   --  Constructors
   ---------------------------------------------------------------------------

   function Make_Proxy_Settings
     (Kind                       : Proxy_Kind;
      Host                       : String := "";
      Port                       : Port_Number := 1_080;
      Dns                        : Dns_Mode := Proxy_Dns;
      Auth                       : Proxy_Auth_Kind := No_Proxy_Auth;
      Username                   : String := "";
      Password                   : String := "";
      Transport_Security         : Network.Connection_Security :=
        Network.Plaintext;
      Allow_Basic_Over_Cleartext : Boolean := False) return Proxy_Settings is
     (The_Kind    => Kind,
      The_Host    => Host_Text.Of_String (Host),
      The_Port    => Port,
      The_Dns     => Dns,
      The_Auth    => Auth,
      User        => Cred_Text.Of_String (Username),
      Pass        => Cred_Text.Of_String (Password),
      Transport   => Transport_Security,
      Unsafe_Set  =>
        (if Allow_Basic_Over_Cleartext
         then Smtplib.Unsafe.Only (Smtplib.Unsafe.Proxy_Basic_Over_Cleartext)
         else Smtplib.Unsafe.No_Unsafe_Choices));

   function Domain_Destination
     (Name : String; Port : Port_Number) return Proxy_Target is
     (Kind     => Domain_Target,
      The_Port => Port,
      Domain   => Domain_Text.Of_String (Name));

   function IPv4_Destination
     (A, B, C, D : Octet; Port : Port_Number) return Proxy_Target
   is
      Result : Proxy_Target (Kind => IPv4_Target);
   begin
      Result.The_Port := Port;
      Result.Octets := [1 => A, 2 => B, 3 => C, 4 => D, others => 0];
      return Result;
   end IPv4_Destination;

   function IPv6_Destination
     (Bytes : Octet_Array; Port : Port_Number) return Proxy_Target
   is
      Result : Proxy_Target (Kind => IPv6_Target);
   begin
      Result.The_Port := Port;
      for I in 0 .. 15 loop
         Result.Octets (Result.Octets'First + I) := Bytes (Bytes'First + I);
      end loop;
      return Result;
   end IPv6_Destination;

   ---------------------------------------------------------------------------
   --  Target rendering (for HTTP CONNECT authority)
   ---------------------------------------------------------------------------

   function Hex_Group (Hi, Lo : Octet) return String is
      Digits_Set : constant String := "0123456789abcdef";
      V : constant Natural := Natural (Hi) * 256 + Natural (Lo);
   begin
      return
        [1 => Digits_Set (Digits_Set'First + (V / 4096) mod 16),
         2 => Digits_Set (Digits_Set'First + (V / 256) mod 16),
         3 => Digits_Set (Digits_Set'First + (V / 16) mod 16),
         4 => Digits_Set (Digits_Set'First + V mod 16)];
   end Hex_Group;

   --  The bare host of a target (no port): a domain, a dotted-quad, or a
   --  bracketed colon-hex IPv6 literal.
   function Target_Host (T : Proxy_Target) return String is
   begin
      case T.Kind is
         when Domain_Target =>
            return Domain_Text.To_String (T.Domain);
         when IPv4_Target =>
            declare
               function Img (O : Octet) return String is
                  Raw : constant String := Octet'Image (O);
               begin
                  return Raw (Raw'First + 1 .. Raw'Last);
               end Img;
            begin
               return Img (T.Octets (1)) & "." & Img (T.Octets (2)) & "."
                 & Img (T.Octets (3)) & "." & Img (T.Octets (4));
            end;
         when IPv6_Target =>
            declare
               Acc : String (1 .. 45);
               Len : Natural := 0;
               procedure Put (S : String) is
               begin
                  Acc (Len + 1 .. Len + S'Length) := S;
                  Len := Len + S'Length;
               end Put;
            begin
               Put ("[");
               for G in 0 .. 7 loop
                  if G > 0 then
                     Put (":");
                  end if;
                  Put (Hex_Group (T.Octets (2 * G + 1), T.Octets (2 * G + 2)));
               end loop;
               Put ("]");
               return Acc (1 .. Len);
            end;
      end case;
   end Target_Host;

   function Authority (T : Proxy_Target) return String is
     (Target_Host (T) & ":" & Port_Image (T.The_Port));

   ---------------------------------------------------------------------------
   --  HTTP status parsing
   ---------------------------------------------------------------------------

   --  The numeric status of an HTTP status line, or 0 if it is malformed. The
   --  line must be "HTTP/x.y<SP>NNN...", NNN three digits.
   function Http_Status_Code (Line : String) return Natural is
      I     : Integer := Line'First;
      Value : Natural := 0;
   begin
      if Line'Length < 12 or else Line (Line'First .. Line'First + 4) /= "HTTP/"
      then
         return 0;
      end if;
      --  Advance to the first space.
      while I <= Line'Last and then Line (I) /= ' ' loop
         I := I + 1;
      end loop;
      --  Skip spaces.
      while I <= Line'Last and then Line (I) = ' ' loop
         I := I + 1;
      end loop;
      --  Require exactly three digits.
      if I + 2 > Line'Last then
         return 0;
      end if;
      for K in I .. I + 2 loop
         if Line (K) not in '0' .. '9' then
            return 0;
         end if;
         Value := Value * 10 + (Character'Pos (Line (K)) - Character'Pos ('0'));
      end loop;
      return Value;
   end Http_Status_Code;

   --  The first line of a response buffer (up to the first CRLF), as text.
   function First_Line (Buf : Octet_Array; Len : Natural) return String is
   begin
      for I in 2 .. Len loop
         if Buf (I - 1) = CR and then Buf (I) = LF then
            return To_String (Buf (1 .. I - 2));
         end if;
      end loop;
      return "";
   end First_Line;

   ---------------------------------------------------------------------------
   --  HTTP CONNECT
   ---------------------------------------------------------------------------

   procedure Http_Connect_Tunnel
     (Conn     : in out Network.Connections.Connection'Class;
      Settings : Proxy_Settings;
      Target   : Proxy_Target;
      Context  : Network.Connections.Operation_Context;
      Result   : out Tunnel_Result)
   is
      pragma Unreferenced (Context);
      Auth_Line : constant Boolean := Settings.The_Auth = Username_Password;
      Cleartext : constant Boolean :=
        Settings.Transport = Network.Plaintext;
      Wrote     : Boolean;
   begin
      --  PROXY-002: HTTP Basic over an unencrypted proxy needs the opt-in.
      if Auth_Line and then Cleartext
        and then not Allows_Basic_Over_Cleartext (Settings)
      then
         Result := Failed
           (Tunnel_Policy_Refused,
            Proxy_Error
              (Errors.Permission_Denied,
               "smtplib.proxy.basic-over-cleartext-refused",
               "HTTP Basic over an unencrypted proxy requires an explicit "
               & "unsafe opt-in"));
         return;
      end if;

      --  Build and send the CONNECT request. Credentials appear only on the
      --  wire, never in any error this routine can produce.
      declare
         Auth_Header : constant String :=
           (if Auth_Line then
              "Proxy-Authorization: Basic "
              & B64.Encode
                  (To_Octets
                     (Cred_Text.To_String (Settings.User) & ":"
                      & Cred_Text.To_String (Settings.Pass)))
              & ASCII.CR & ASCII.LF
            else "");
         Request : constant String :=
           "CONNECT " & Authority (Target) & " HTTP/1.1" & ASCII.CR & ASCII.LF
           & "Host: " & Authority (Target) & ASCII.CR & ASCII.LF
           & Auth_Header
           & ASCII.CR & ASCII.LF;
      begin
         Write_Bytes (Conn, To_Octets (Request), Wrote);
      end;
      if not Wrote then
         Result := Failed
           (Tunnel_Transport_Error,
            Proxy_Error (Errors.Unavailable, "smtplib.proxy.connect-write-failed"));
         return;
      end if;

      --  Read and parse one bounded response.
      declare
         Buf      : Octet_Array (1 .. Max_Http_Response);
         Len      : Natural;
         Complete : Boolean;
         Overflow : Boolean;
      begin
         Read_Http_Response (Conn, Buf, Len, Complete, Overflow);
         if Overflow then
            Result := Failed
              (Tunnel_Malformed,
               Proxy_Error (Errors.Limit_Exceeded,
                            "smtplib.proxy.connect-response-too-large"));
            return;
         end if;
         if not Complete then
            Result := Failed
              (Tunnel_Malformed,
               Proxy_Error (Errors.Malformed_Input,
                            "smtplib.proxy.connect-response-incomplete"));
            return;
         end if;
         declare
            Status_Line : constant String := First_Line (Buf, Len);
            Code        : constant Natural := Http_Status_Code (Status_Line);
         begin
            if Code = 0 then
               Result := Failed
                 (Tunnel_Malformed,
                  Proxy_Error (Errors.Malformed_Input,
                               "smtplib.proxy.connect-status-malformed"));
            elsif Code in 200 .. 299 then
               Result := Ok_Result;
            else
               Result := Failed
                 (Tunnel_Rejected,
                  Proxy_Error (Errors.Rejected, "smtplib.proxy.connect-rejected")
                    .With_Argument ("status", Nat_Image (Code)));
            end if;
         end;
      end;
   end Http_Connect_Tunnel;

   ---------------------------------------------------------------------------
   --  SOCKS5
   ---------------------------------------------------------------------------

   procedure Socks5_Tunnel
     (Conn     : in out Network.Connections.Connection'Class;
      Settings : Proxy_Settings;
      Target   : Proxy_Target;
      Context  : Network.Connections.Operation_Context;
      Result   : out Tunnel_Result)
   is
      pragma Unreferenced (Context);
      Offer_Userpass : constant Boolean :=
        Settings.The_Auth = Username_Password and then Has_Credentials (Settings);
      Wrote : Boolean;
      Ok    : Boolean;
   begin
      --  Config: under Local_Dns a domain target must have been resolved first.
      if Target.Kind = Domain_Target and then Settings.The_Dns = Local_Dns then
         Result := Failed
           (Tunnel_Config_Error,
            Proxy_Error
              (Errors.Invalid_Input, "smtplib.proxy.local-dns-domain-target",
               "a domain target must be resolved locally before a Local_Dns "
               & "SOCKS5 CONNECT"));
         return;
      end if;

      --  1. Greeting: offer no-auth, plus user/pass when configured.
      declare
         Greeting : constant Octet_Array :=
           (if Offer_Userpass then [5, 2, 0, 2] else [5, 1, 0]);
      begin
         Write_Bytes (Conn, Greeting, Wrote);
      end;
      if not Wrote then
         Result := Failed
           (Tunnel_Transport_Error,
            Proxy_Error (Errors.Unavailable,
                         "smtplib.proxy.socks5-greeting-write-failed"));
         return;
      end if;

      --  2. Method selection: [ver, method].
      declare
         Sel : Octet_Array (1 .. 2);
      begin
         Read_Exact (Conn, Sel, 2, Ok);
         if not Ok or else Sel (1) /= 5 then
            Result := Failed
              (Tunnel_Malformed,
               Proxy_Error (Errors.Malformed_Input,
                            "smtplib.proxy.socks5-method-malformed"));
            return;
         end if;
         case Sel (2) is
            when 0 =>
               null;  --  no authentication
            when 2 =>
               if not Offer_Userpass then
                  Result := Failed
                    (Tunnel_Auth_Refused,
                     Proxy_Error (Errors.Permission_Denied,
                                  "smtplib.proxy.socks5-auth-unavailable"));
                  return;
               end if;
               --  RFC 1929 user/pass sub-negotiation. Credentials go on the
               --  wire only, never into an error.
               declare
                  U : constant String := Cred_Text.To_String (Settings.User);
                  P : constant String := Cred_Text.To_String (Settings.Pass);
                  Req : Octet_Array (1 .. 3 + U'Length + P'Length);
                  Ix  : Natural := 0;
                  procedure Append (B : Octet) is
                  begin
                     Ix := Ix + 1;
                     Req (Ix) := B;
                  end Append;
                  Reply : Octet_Array (1 .. 2);
               begin
                  Append (1);                    --  sub-negotiation version
                  Append (Octet (U'Length));
                  for B of To_Octets (U) loop
                     Append (B);
                  end loop;
                  Append (Octet (P'Length));
                  for B of To_Octets (P) loop
                     Append (B);
                  end loop;
                  Write_Bytes (Conn, Req, Wrote);
                  if not Wrote then
                     Result := Failed
                       (Tunnel_Transport_Error,
                        Proxy_Error (Errors.Unavailable,
                                     "smtplib.proxy.socks5-auth-write-failed"));
                     return;
                  end if;
                  Read_Exact (Conn, Reply, 2, Ok);
                  if not Ok or else Reply (1) /= 1 then
                     Result := Failed
                       (Tunnel_Malformed,
                        Proxy_Error (Errors.Malformed_Input,
                                     "smtplib.proxy.socks5-auth-malformed"));
                     return;
                  end if;
                  if Reply (2) /= 0 then
                     Result := Failed
                       (Tunnel_Auth_Refused,
                        Proxy_Error (Errors.Permission_Denied,
                                     "smtplib.proxy.socks5-auth-rejected"));
                     return;
                  end if;
               end;
            when 16#FF# =>
               Result := Failed
                 (Tunnel_Auth_Refused,
                  Proxy_Error (Errors.Permission_Denied,
                               "smtplib.proxy.socks5-no-acceptable-method"));
               return;
            when others =>
               Result := Failed
                 (Tunnel_Malformed,
                  Proxy_Error (Errors.Malformed_Input,
                               "smtplib.proxy.socks5-method-unsupported"));
               return;
         end case;
      end;

      --  3. CONNECT request: [5,1,0, ATYP, addr..., port_hi, port_lo].
      declare
         Port_Hi : constant Octet := Octet (Natural (Target.The_Port) / 256);
         Port_Lo : constant Octet := Octet (Natural (Target.The_Port) mod 256);
      begin
         case Target.Kind is
            when IPv4_Target =>
               Write_Bytes
                 (Conn,
                  [5, 1, 0, 1,
                   Target.Octets (1), Target.Octets (2),
                   Target.Octets (3), Target.Octets (4),
                   Port_Hi, Port_Lo],
                  Wrote);
            when IPv6_Target =>
               declare
                  Req : Octet_Array (1 .. 22);
               begin
                  Req (1 .. 4) := [5, 1, 0, 4];
                  Req (5 .. 20) := Octet_Array (Target.Octets);
                  Req (21) := Port_Hi;
                  Req (22) := Port_Lo;
                  Write_Bytes (Conn, Req, Wrote);
               end;
            when Domain_Target =>
               declare
                  D   : constant String := Domain_Text.To_String (Target.Domain);
                  Req : Octet_Array (1 .. 4 + 1 + D'Length + 2);
               begin
                  Req (1 .. 4) := [5, 1, 0, 3];
                  Req (5) := Octet (D'Length);
                  Req (6 .. 5 + D'Length) := To_Octets (D);
                  Req (Req'Last - 1) := Port_Hi;
                  Req (Req'Last) := Port_Lo;
                  Write_Bytes (Conn, Req, Wrote);
               end;
         end case;
      end;
      if not Wrote then
         Result := Failed
           (Tunnel_Transport_Error,
            Proxy_Error (Errors.Unavailable,
                         "smtplib.proxy.socks5-connect-write-failed"));
         return;
      end if;

      --  4. Reply: [ver, rep, rsv, atyp, bnd.addr..., port(2)]. Bounded parse.
      declare
         Head : Octet_Array (1 .. 4);
         Skip : Octet_Array (1 .. Max_Socks5_Reply);
         Addr_Len : Natural;
      begin
         Read_Exact (Conn, Head, 4, Ok);
         if not Ok or else Head (1) /= 5 or else Head (3) /= 0 then
            Result := Failed
              (Tunnel_Malformed,
               Proxy_Error (Errors.Malformed_Input,
                            "smtplib.proxy.socks5-reply-malformed"));
            return;
         end if;
         if Head (2) /= 0 then
            Result := Failed
              (Tunnel_Rejected,
               Proxy_Error (Errors.Rejected, "smtplib.proxy.socks5-rejected")
                 .With_Argument ("rep", Nat_Image (Natural (Head (2)))));
            return;
         end if;
         case Head (4) is
            when 1 => Addr_Len := 4;
            when 4 => Addr_Len := 16;
            when 3 =>
               declare
                  L : Octet_Array (1 .. 1);
               begin
                  Read_Exact (Conn, L, 1, Ok);
                  if not Ok then
                     Result := Failed
                       (Tunnel_Malformed,
                        Proxy_Error (Errors.Malformed_Input,
                                     "smtplib.proxy.socks5-reply-malformed"));
                     return;
                  end if;
                  Addr_Len := Natural (L (1));
               end;
            when others =>
               Result := Failed
                 (Tunnel_Malformed,
                  Proxy_Error (Errors.Malformed_Input,
                               "smtplib.proxy.socks5-reply-atyp-bad"));
               return;
         end case;
         --  Drain the bound address and 2-byte port, bounded.
         if Addr_Len + 2 > Skip'Length then
            Result := Failed
              (Tunnel_Malformed,
               Proxy_Error (Errors.Limit_Exceeded,
                            "smtplib.proxy.socks5-reply-too-large"));
            return;
         end if;
         Read_Exact (Conn, Skip, Addr_Len + 2, Ok);
         if not Ok then
            Result := Failed
              (Tunnel_Malformed,
               Proxy_Error (Errors.Malformed_Input,
                            "smtplib.proxy.socks5-reply-incomplete"));
            return;
         end if;
         Result := Ok_Result;
      end;
   end Socks5_Tunnel;

end Smtplib.Proxies;

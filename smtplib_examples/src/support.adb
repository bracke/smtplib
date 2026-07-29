--  Support -- implementation.
with Ada.Text_IO;              use Ada.Text_IO;
with Ada.Environment_Variables;

with Smtplib.Results;
with Smtplib.Transactions;
with Smtplib.Unsafe;

package body Support is

   package R renames Smtplib.Results;
   package Txn renames Smtplib.Transactions;
   package U renames Smtplib.Unsafe;

   function Img (N : Natural) return String;

   ---------------------------------------------------------------------------
   --  Providers
   ---------------------------------------------------------------------------

   overriding procedure Read_Now
     (Provider : in out Fixed_Clock; Value : out H.Header_Date)
   is
      pragma Unreferenced (Provider);
   begin
      Value := H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0));
   end Read_Now;

   overriding procedure Next_Message_Id
     (Provider : in out Fixed_Ids; Value : out H.Message_Id)
   is
      pragma Unreferenced (Provider);
   begin
      Value := H.Value (H.Make_Message_Id ("example", "smtplib.invalid"));
   end Next_Message_Id;

   overriding procedure Next_Boundary
     (Provider : in out Fixed_Boundaries; Value : out M.Boundary_Delimiter) is
   begin
      Provider.N := Provider.N + 1;
      Value := M.Make_Boundary ("b" & Img (Provider.N));
   end Next_Boundary;

   ---------------------------------------------------------------------------
   --  Small helpers
   ---------------------------------------------------------------------------

   function Img (N : Natural) return String is
      S : constant String := Natural'Image (N);
   begin
      return S (S'First + 1 .. S'Last);
   end Img;

   function Mailbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));

   function Address (S : String) return A.Header_Address is
     (A.From_Mailbox (Mailbox (S)));

   function Bytes (S : String) return Smtplib.Octet_Array is
      Buf : Smtplib.Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) :=
           Smtplib.Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   function One_To (Sender, Recipient : String) return Env.Envelope is
      E  : constant Env.Envelope :=
        Env.Create_Envelope (A.Value (A.Parse_Reverse_Path (Sender)));
      AR : constant Env.Add_Result :=
        Env.Add_Recipient (E, A.Value (A.Parse_Forward_Path (Recipient)));
   begin
      return Env.Value (AR);
   end One_To;

   function Add_To (E : Env.Envelope; Recipient : String) return Env.Envelope is
      AR : constant Env.Add_Result :=
        Env.Add_Recipient (E, A.Value (A.Parse_Forward_Path (Recipient)));
   begin
      return Env.Value (AR);
   end Add_To;

   ---------------------------------------------------------------------------
   --  Offline backends
   ---------------------------------------------------------------------------

   overriding procedure Resolve
     (This       : in out Offline_Resolver;
      Host       : Net.Host_Name;
      Preference : Net.Family_Preference;
      Context    : Clk.Operation_Context;
      Addresses  : out Res.Resolved_Addresses;
      Status     : out Res.Resolve_Status)
   is
      pragma Unreferenced (This, Host, Preference, Context);
   begin
      Addresses := Res.Empty_Addresses;
      Addresses :=
        Res.Append (Addresses, Net.Make_IPv4_Address (127, 0, 0, 1, 587));
      Status := Res.Resolved;
   end Resolve;

   overriding procedure Connect
     (This          : in out Offline_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status)
   is
      pragma Unreferenced (This, Target, Endpoint_Info, Context);
   begin
      Conn   := null;
      Status := Connectors.Connect_Failed;
   end Connect;

   ---------------------------------------------------------------------------
   --  Environment credential provider
   ---------------------------------------------------------------------------

   function Env_Of (Name : String) return String is
     (if Ada.Environment_Variables.Exists (Name)
      then Ada.Environment_Variables.Value (Name) else "");

   overriding procedure Provide
     (Provider : in out Env_Credentials;
      Request  : Auth.Credential_Request;
      Cred     : in out Auth.Credentials;
      Status   : out Auth.Provision_Status)
   is
      pragma Unreferenced (Provider);
      Mech : constant Auth.Mechanism_Name := Auth.Requested_Mechanism (Request);
   begin
      if Auth.Is_Oauth_Mechanism (Mech) then
         declare
            User  : constant String := Env_Of ("SMTP_USERNAME");
            Token : constant String := Env_Of ("SMTP_OAUTH_TOKEN");
         begin
            if Token = "" then
               Status := Auth.Credentials_Unavailable;
               return;
            end if;
            if User /= "" then
               Auth.Set_Username (Cred, User);
            end if;
            Auth.Set_Token (Cred, Token);
            Status := Auth.Credentials_Provided;
         end;
      else
         declare
            User : constant String := Env_Of ("SMTP_USERNAME");
            Pass : constant String := Env_Of ("SMTP_PASSWORD");
         begin
            if User = "" or else Pass = "" then
               Status := Auth.Credentials_Unavailable;
               return;
            end if;
            Auth.Set_Username (Cred, User);
            Auth.Set_Password (Cred, Pass);
            Status := Auth.Credentials_Provided;
         end;
      end if;
   end Provide;

   ---------------------------------------------------------------------------
   --  Runtime
   ---------------------------------------------------------------------------

   function Offline_Runtime
     (Resolver    : access Res.Resolver'Class;
      Connector   : access Connectors.Connector'Class;
      Provider    : access Auth.Credential_Provider'Class := null;
      Diagnostics : access Ext.Diagnostic_Sink'Class := null;
      Progress    : access Ext.Progress_Sink'Class := null)
      return Cfg.Client_Runtime is
     (Cfg.Make_Runtime
        (Resolver     => Resolver,
         Connector    => Connector,
         Provider     => Provider,
         Random       => Test_RNG'Access,
         Capabilities => Bk.Full_Capabilities,
         Diagnostics  => Diagnostics,
         Progress     => Progress));

   ---------------------------------------------------------------------------
   --  Printers
   ---------------------------------------------------------------------------

   procedure Heading (Title : String) is
   begin
      New_Line;
      Put_Line ("=== " & Title & " ===");
   end Heading;

   procedure Acceptance_Vs_Delivery is
   begin
      Put_Line
        ("  NOTE: an SMTP 2xx is the server ACCEPTING responsibility for the");
      Put_Line
        ("        message. It is NOT proof the message reached the mailbox.");
   end Acceptance_Vs_Delivery;

   procedure Print_Result (Result : Sub.Submission_Result) is
   begin
      Put_Line ("  outcome        : " & Sub.Outcome (Result)'Image);
      Put_Line ("  confidence     : " & Sub.Confidence (Result)'Image);
      Put_Line ("  is-success     : " & Boolean'Image (Sub.Is_Success (Result)));
      Put_Line ("  reusability    : " & Sub.Reusability (Result)'Image);

      Put_Line
        ("  recipients     :" & Natural'Image (Sub.Recipient_Result_Count (Result)));
      for I in 1 .. Sub.Recipient_Result_Count (Result) loop
         declare
            RR : constant Txn.Recipient_Result := Sub.Recipient_Outcome (Result, I);
         begin
            Put_Line
              ("    [" & Img (I) & "] status=" & RR.Status'Image
               & " code=" & Img (RR.Reply_Code));
         end;
      end loop;

      Put_Line ("  attempts       :" & Natural'Image (Sub.Attempt_Count (Result)));
      for I in 1 .. Sub.Attempt_Count (Result) loop
         Put_Line
           ("    #" & Img (Natural (Sub.Attempt_Number (Result, I)))
            & " outcome=" & Sub.Attempt_Outcome (Result, I)'Image
            & " decision=" & Sub.Attempt_Decision (Result, I)'Image);
      end loop;

      declare
         W : constant R.Warning_List := Sub.Warnings (Result);
      begin
         Put_Line ("  warnings       :" & Natural'Image (R.Length (W)));
         for I in 1 .. R.Length (W) loop
            Put_Line ("    - " & R.Kind (R.Element (W, I))'Image);
         end loop;
      end;

      if not U.Is_Empty (Sub.Unsafe_Choices (Result)) then
         Put_Line ("  UNSAFE choices are in effect for this submission.");
      end if;

      Acceptance_Vs_Delivery;
   end Print_Result;

   procedure Print_Plan (Plan : Ser.Serialization_Plan) is
   begin
      if Ser.Is_Exact_Size (Plan) then
         Put_Line
           ("  serialized size: exactly"
            & Smtplib.Octet_Count'Image (Ser.Exact_Size (Plan)) & " octets");
      else
         Put_Line ("  serialized size: not exactly known in advance");
      end if;
   end Print_Plan;

end Support;

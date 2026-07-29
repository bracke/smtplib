with AUnit.Assertions; use AUnit.Assertions;

with Smtplib.Addresses;
with Smtplib.Headers;
with Smtplib.Limits;
with Smtplib.Message_Sources;
with Smtplib.Message_Sources.Memory;
with Smtplib.Messages;
with Smtplib.Mime;
with Smtplib.Protocol_Replies;

with Tls_Doubles;

package body Stack_Support is

   package A renames Smtplib.Addresses;
   package H renames Smtplib.Headers;
   package Mem renames Smtplib.Message_Sources.Memory;
   package M renames Smtplib.Messages;
   package MIME renames Smtplib.Mime;
   package R renames Smtplib.Protocol_Replies;
   package TD renames Tls_Doubles;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Normal_Submission_Defaults;

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   ---------------------------------------------------------------------------
   --  Doubles
   ---------------------------------------------------------------------------

   overriding procedure Resolve
     (This       : in out Fixed_Resolver;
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
        Res.Append (Addresses, Net.Make_IPv4_Address (127, 0, 0, 1, 25));
      Status := Res.Resolved;
   end Resolve;

   overriding procedure Connect
     (This          : in out Fixed_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status)
   is
      pragma Unreferenced (Target, Endpoint_Info, Context);
   begin
      Conn := This.Conn;
      Status := Connectors.Connected;
   end Connect;

   function Endpoint return Net.Endpoint is
     (Net.Make_Endpoint
        ("mail.example.com", 25, Net.Plaintext, "client.example",
         "mail.example.com"));

   procedure Open_Ready
     (C      : aliased in out SS.Scripted_Connection;
      Rslv   : aliased in out Fixed_Resolver'Class;
      Cnr    : aliased in out Fixed_Connector'Class;
      S      : in out Sess.Session;
      Script : SS.Script;
      Result : out Sess.Open_Result)
   is
      Ctx : Clk.Operation_Context;
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (S, Sess.Make_Config (Endpoint),
         Sess.Make_Backends (Rslv'Access, Cnr'Access), Ctx, Result);
   end Open_Ready;

   ---------------------------------------------------------------------------
   --  Capability helpers
   ---------------------------------------------------------------------------

   function Ehlo_Reply
     (Pipelining : Boolean := False;
      Size       : Boolean := True;
      Eight_Bit  : Boolean := False;
      Chunking   : Boolean := False) return String
   is
      Acc : constant String := SS.Cont (250, "mail.example.com Hello");
   begin
      return Acc
        & (if Pipelining then SS.Cont (250, "PIPELINING") else "")
        & (if Size then SS.Cont (250, "SIZE 10000000") else "")
        & (if Eight_Bit then SS.Cont (250, "8BITMIME") else "")
        & (if Chunking then SS.Cont (250, "CHUNKING")
                            & SS.Cont (250, "BINARYMIME") else "")
        & SS.Line (250, "HELP");
   end Ehlo_Reply;

   function Make_Reply (Msg : String) return R.Reply is
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
   begin
      R.Feed (P, Bytes (Msg), C);
      return R.Current_Reply (P);
   end Make_Reply;

   function Make_Caps
     (Ehlo : String; Gen : Caps.Generation_Number := 1) return Caps.Capability_Set
   is
      O : constant Caps.Parse_Outcome :=
        Caps.Parse (Make_Reply (Ehlo), Def, Generation => Gen);
   begin
      return Caps.Snapshot (O);
   end Make_Caps;

   ---------------------------------------------------------------------------
   --  Message + plan
   ---------------------------------------------------------------------------

   type Fixed_Clock is new M.Clock_Provider with record
      D : H.Header_Date;
   end record;
   overriding procedure Read_Now
     (Provider : in out Fixed_Clock; Value : out H.Header_Date);
   overriding procedure Read_Now
     (Provider : in out Fixed_Clock; Value : out H.Header_Date) is
   begin
      Value := Provider.D;
   end Read_Now;

   type Counting_Ids is new M.Message_Id_Provider with null record;
   overriding procedure Next_Message_Id
     (Provider : in out Counting_Ids; Value : out H.Message_Id);
   overriding procedure Next_Message_Id
     (Provider : in out Counting_Ids; Value : out H.Message_Id)
   is
      pragma Unreferenced (Provider);
   begin
      Value := H.Value (H.Make_Message_Id ("m", "test.example"));
   end Next_Message_Id;

   type Seq_Boundaries is new M.Boundary_Provider with null record;
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter);
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter)
   is
      pragma Unreferenced (Provider);
   begin
      Value := M.Make_Boundary ("b0");
   end Next_Boundary;

   function Hmbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));

   Plan_Body : aliased constant Octet_Array := Bytes ("Hello world");
   Bin_Body  : aliased constant Octet_Array :=
     [16#00#, 16#01#, 16#02#, 16#FF#, 16#0D#, 16#0A#, 16#2E#, 16#80#];

   procedure Common_Headers (B : in out M.Message_Builder) is
      AO : M.Build_Outcome;
   begin
      M.Set_From
        (B, H.Append (H.Empty_Mailbox_List, Hmbox ("alice@example.com")));
      M.Add_To (B, A.From_Mailbox (Hmbox ("bob@example.com")), AO);
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Hi")));
      M.Set_Date (B, H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      M.Set_Message_Id (B, H.Value (H.Make_Message_Id ("fixed", "example.com")));
   end Common_Headers;

   function Text_Plan return Ser.Serialization_Plan is
      Src_H : aliased Mem.Memory_Source (Plan_Body'Access);
      Tree  : constant MIME.Build_Result :=
        MIME.Make_Discrete
          (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock :=
        (D => H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Assert (MIME.Is_Success (Tree), "stack_support: tree ok");
      Common_Headers (B);
      M.Set_Mime_Root (B, MIME.Value (Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "stack_support: finalize ok");
      declare
         PO : constant Ser.Plan_Outcome := Ser.Plan (Msg, Ser.Default_Profile);
      begin
         Assert (Ser.Is_Success (PO), "stack_support: plan ok");
         return Ser.Value (PO);
      end;
   end Text_Plan;

   function Binary_Plan return Ser.Serialization_Plan is
      Src_H : aliased Mem.Memory_Source (Bin_Body'Access);
      Tree  : constant MIME.Build_Result :=
        MIME.Make_Discrete
          (MIME.Application_Octet_Stream, MIME.CTE_Binary,
           Src_H'Unchecked_Access);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock :=
        (D => H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Assert (MIME.Is_Success (Tree), "stack_support: binary tree ok");
      Common_Headers (B);
      M.Set_Mime_Root (B, MIME.Value (Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "stack_support: binary finalize ok");
      declare
         PO : constant Ser.Plan_Outcome := Ser.Plan (Msg, Ser.Default_Profile);
      begin
         Assert (Ser.Is_Success (PO), "stack_support: binary plan ok");
         return Ser.Value (PO);
      end;
   end Binary_Plan;

end Stack_Support;

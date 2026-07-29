with Smtplib.Addresses;
with Smtplib.Headers;
with Smtplib.Internal.Codecs.Base64;
with Smtplib.Internal.Codecs.Encoded_Words;
with Smtplib.Internal.Codecs.Folding;
with Smtplib.Internal.Codecs.Quoted_Printable;

package body Smtplib.Serialization is

   package Addr renames Smtplib.Addresses;
   package Hdr renames Smtplib.Headers;
   package Mime renames Smtplib.Mime;
   package Msgs renames Smtplib.Messages;
   package Src_Pkg renames Smtplib.Message_Sources;
   package Clocks renames Smtplib.Network.Clocks;
   package B64 renames Smtplib.Internal.Codecs.Base64;
   package QP renames Smtplib.Internal.Codecs.Quoted_Printable;
   package EW renames Smtplib.Internal.Codecs.Encoded_Words;
   package Fold renames Smtplib.Internal.Codecs.Folding;

   use type Mime.Content_Transfer_Encoding;
   use type Mime.Entity_Kind;
   use type Mime.Transport_Class;
   use type Src_Pkg.Open_Outcome;

   CRLF : constant String := [Character'Val (13), Character'Val (10)];

   Wrap_Col     : constant := 76;      --  base64 body line width
   Read_Chunk   : constant := 4096;    --  streaming read buffer

   Months : constant array (Hdr.Month_Name) of String (1 .. 3) :=
     ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

   ---------------------------------------------------------------------------
   --  Small pure helpers
   ---------------------------------------------------------------------------

   function To_Octets (S : String) return Octet_Array is
      R : Octet_Array (1 .. S'Length);
      I : Natural := 0;
   begin
      for C of S loop
         I := I + 1;
         R (I) := Octet (Character'Pos (C));
      end loop;
      return R;
   end To_Octets;

   function Is_Ascii (S : String) return Boolean is
   begin
      for C of S loop
         if Character'Pos (C) >= 128 then
            return False;
         end if;
      end loop;
      return True;
   end Is_Ascii;

   function Two (N : Natural) return String is
      D : constant array (0 .. 9) of Character := "0123456789";
   begin
      return [D (N / 10 mod 10), D (N mod 10)];
   end Two;

   function Nat_Image (N : Natural) return String is
      S : constant String := Natural'Image (N);
   begin
      return S (S'First + 1 .. S'Last);
   end Nat_Image;

   Hex_Upper : constant String := "0123456789ABCDEF";

   function Hex_Nibble (N : Natural) return Character is (Hex_Upper (N + 1));

   ---------------------------------------------------------------------------
   --  Header-date rendering (RFC 5322, day-of-week omitted -- it is optional)
   ---------------------------------------------------------------------------

   function Render_Date (D : Hdr.Header_Date) return String is
      Off  : constant Integer := Hdr.Zone_Offset_Minutes (D);
      Mag  : constant Natural := abs Off;
      Sign : constant Character := (if Off < 0 then '-' else '+');
   begin
      return
        Nat_Image (Hdr.Day (D)) & " " & Months (Hdr.Month (D)) & " "
        & Nat_Image (Hdr.Year (D)) & " "
        & Two (Hdr.Hour (D)) & ":" & Two (Hdr.Minute (D)) & ":"
        & Two (Hdr.Second (D)) & " "
        & Sign & Two (Mag / 60) & Two (Mag mod 60);
   end Render_Date;

   ---------------------------------------------------------------------------
   --  Phrase / mailbox rendering
   ---------------------------------------------------------------------------

   function Needs_Quoting (S : String) return Boolean is
   begin
      for C of S loop
         if C in '(' | ')' | '<' | '>' | '@' | ',' | ';' | ':' | '\' | '"'
                 | '[' | ']'
         then
            return True;
         end if;
      end loop;
      return False;
   end Needs_Quoting;

   function Quote (S : String) return String is
      R : String (1 .. 2 * S'Length + 2);
      L : Natural := 0;
   begin
      L := L + 1; R (L) := '"';
      for C of S loop
         if C = '"' or else C = '\' then
            L := L + 1; R (L) := '\';
         end if;
         L := L + 1; R (L) := C;
      end loop;
      L := L + 1; R (L) := '"';
      return R (1 .. L);
   end Quote;

   function Join_Words (L : EW.Word_List) return String is
      function Rec (I : Positive) return String is
        (if I = EW.Word_Count (L) then EW.Word (L, I)
         else EW.Word (L, I) & " " & Rec (I + 1));
   begin
      if EW.Word_Count (L) = 0 then
         return "";
      end if;
      return Rec (1);
   end Join_Words;

   --  Render a display phrase for the given profile. Sets Encoded when RFC 2047
   --  encoded words were used.
   function Render_Phrase
     (Text : String; Prof : Serialization_Profile; Encoded : out Boolean)
      return String is
   begin
      Encoded := False;
      if Text = "" then
         return "";
      end if;
      if Is_Ascii (Text) then
         if Needs_Quoting (Text) then
            return Quote (Text);
         else
            return Text;
         end if;
      end if;
      --  Non-ASCII.
      if Prof in Strict_Traditional | Modern_Compatible then
         Encoded := True;
         return Join_Words (EW.Encode (Text));
      else
         return Text;   --  Native_Utf8 / Preserve_Preencoded: verbatim UTF-8
      end if;
   end Render_Phrase;

   function Render_Mailbox
     (M : Addr.Header_Mailbox; Prof : Serialization_Profile) return String
   is
      Addr_Spec : constant String := Addr.Serialize (Addr.Mailbox (M));
   begin
      if Addr.Has_Display_Name (M) then
         declare
            Ignored : Boolean;
            Phrase  : constant String :=
              Render_Phrase (Addr.Display_Name (M), Prof, Ignored);
         begin
            if Phrase = "" then
               return Addr_Spec;
            end if;
            return Phrase & " <" & Addr_Spec & ">";
         end;
      else
         return Addr_Spec;
      end if;
   end Render_Mailbox;

   function Render_Group
     (G : Addr.Address_Group; Prof : Serialization_Profile) return String
   is
      Ignored : Boolean;
      Result  : String (1 .. 4000);
      Len     : Natural := 0;
      procedure App (S : String) is
      begin
         Result (Len + 1 .. Len + S'Length) := S;
         Len := Len + S'Length;
      end App;
   begin
      App (Render_Phrase (Addr.Group_Name (G), Prof, Ignored));
      App (":");
      for I in 1 .. Addr.Member_Count (G) loop
         App (" ");
         App (Render_Mailbox (Addr.Member (G, I), Prof));
         if I < Addr.Member_Count (G) then
            App (",");
         end if;
      end loop;
      App (";");
      return Result (1 .. Len);
   end Render_Group;

   function Render_Address
     (A : Addr.Header_Address; Prof : Serialization_Profile) return String is
     (if Addr.Is_Group (A) then Render_Group (Addr.As_Group (A), Prof)
      else Render_Mailbox (Addr.As_Mailbox (A), Prof));

   ---------------------------------------------------------------------------
   --  RFC 2231 parameter encoding
   ---------------------------------------------------------------------------

   function Is_Attr_Char (C : Character) return Boolean is
     (C in 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '-' | '_' | '.');

   function Pct_Encode (S : String) return String is
      R : String (1 .. 3 * S'Length);
      L : Natural := 0;
   begin
      for C of S loop
         if Is_Attr_Char (C) then
            L := L + 1; R (L) := C;
         else
            L := L + 1; R (L) := '%';
            L := L + 1; R (L) := Hex_Nibble (Character'Pos (C) / 16);
            L := L + 1; R (L) := Hex_Nibble (Character'Pos (C) mod 16);
         end if;
      end loop;
      return R (1 .. L);
   end Pct_Encode;

   Tspecials : constant String := "()<>@,;:\" & '"' & "/[]?=";

   function Param_Needs_Quote (Value : String) return Boolean is
   begin
      if Value = "" then
         return True;
      end if;
      for C of Value loop
         if C <= ' ' then
            return True;
         end if;
         for T of Tspecials loop
            if C = T then
               return True;
            end if;
         end loop;
      end loop;
      return False;
   end Param_Needs_Quote;

   ---------------------------------------------------------------------------
   --  Bounded piece list used to fold a structured header value
   ---------------------------------------------------------------------------

   Max_Pieces : constant := 64;
   package Piece_Store is new Smtplib.Text.Bounded (300);
   package Line_Store  is new Smtplib.Text.Bounded (Fold.Max_Folded);
   type Piece_Array is array (1 .. Max_Pieces) of Piece_Store.Bounded_String;

   type Pieces is record
      Count : Natural := 0;
      Items : Piece_Array := [others => Piece_Store.Empty];
   end record;

   procedure Add_Piece (P : in out Pieces; S : String) is
   begin
      if P.Count < Max_Pieces then
         P.Count := P.Count + 1;
         P.Items (P.Count) := Piece_Store.Clamp (S);
      end if;
   end Add_Piece;

   --  Append the token(s) for one RFC 2231 / RFC 2045 parameter.
   procedure Add_Param
     (P     : in out Pieces;
      Name  : String;
      Value : String;
      Lang  : String := "")
   is
      Extended : constant Boolean := not Is_Ascii (Value) or else Lang /= "";
   begin
      if not Extended then
         if Param_Needs_Quote (Value) then
            Add_Piece (P, Name & "=" & Quote (Value));
         else
            Add_Piece (P, Name & "=" & Value);
         end if;
         return;
      end if;
      --  Extended encoding (RFC 2231), continued in 60-octet segments.
      declare
         Seg_Size : constant := 60;
         First    : Boolean := True;
         Idx      : Natural := 0;
         Pos      : Natural := Value'First;
      begin
         while Pos <= Value'Last loop
            declare
               Last  : constant Natural :=
                 Natural'Min (Value'Last, Pos + Seg_Size - 1);
               Chunk : constant String := Value (Pos .. Last);
               Head  : constant String :=
                 (if First then "UTF-8'" & Lang & "'" else "");
            begin
               Add_Piece
                 (P, Name & "*" & Nat_Image (Idx) & "*="
                  & Head & Pct_Encode (Chunk));
            end;
            First := False;
            Idx := Idx + 1;
            Pos := Pos + Seg_Size;
         end loop;
         if First then   --  empty value: still emit one extended segment
            Add_Piece (P, Name & "*0*=" & "UTF-8'" & Lang & "'");
         end if;
      end;
   end Add_Param;

   --  Fold a structured header whose value is a base plus a piece list.
   --  Pieces after the base are semicolon-separated parameters.
   procedure Fold_Structured
     (Name    : String;
      Base    : String;
      P       : Pieces;
      Ok      : out Boolean;
      Folded  : out Line_Store.Bounded_String)
   is
      Tokens : Fold.Token_List := Fold.Empty_Token_List;
      Suffix : constant String := (if P.Count > 0 then ";" else "");
   begin
      Tokens := Fold.Add (Tokens, Base & Suffix);
      for I in 1 .. P.Count loop
         declare
            Tail : constant String := (if I < P.Count then ";" else "");
         begin
            Tokens := Fold.Add
              (Tokens, Piece_Store.To_String (P.Items (I)) & Tail);
         end;
      end loop;
      declare
         R : constant Fold.Fold_Result := Fold.Fold (Name, Tokens);
      begin
         Ok := Fold.Is_Success (R);
         if Ok then
            Folded := Line_Store.Clamp (Fold.Value (R));
         else
            Folded := Line_Store.Empty;
         end if;
      end;
   end Fold_Structured;

   ---------------------------------------------------------------------------
   --  Content-* value builders (return the folded line, no trailing CRLF)
   ---------------------------------------------------------------------------

   --  The boundary delimiter for a multipart node, "" when none / not multipart.
   function Boundary_For
     (Message : Msgs.Finalized_Message; Node : Mime.Node_Reference) return String
   is
   begin
      for I in 1 .. Msgs.Boundary_Count (Message) loop
         if Msgs.Boundary_Node (Message, I) = Node then
            return Msgs.Boundary (Message, I);
         end if;
      end loop;
      return "";
   end Boundary_For;

   procedure Build_Content_Type
     (Tree    : Mime.Mime_Tree;
      Node    : Mime.Node_Reference;
      Message : Msgs.Finalized_Message;
      Ok      : out Boolean;
      Folded  : out Line_Store.Bounded_String)
   is
      MT   : constant Mime.Media_Type := Mime.Media (Tree, Node);
      Base : constant String := Mime.Main_Type (MT) & "/" & Mime.Sub_Type (MT);
      P    : Pieces;
   begin
      for I in 1 .. Mime.Parameter_Count (MT) loop
         declare
            Par : constant Mime.Content_Parameter := Mime.Parameter (MT, I);
            Lng : constant String :=
              (if Mime.Has_Language (Par) then Mime.Language (Par) else "");
         begin
            Add_Param (P, Mime.Parameter_Name (Par), Mime.Parameter_Value (Par), Lng);
         end;
      end loop;
      if Mime.Kind (Tree, Node) = Mime.Multipart_Entity then
         Add_Param (P, "boundary", Boundary_For (Message, Node));
      end if;
      Fold_Structured ("Content-Type", Base, P, Ok, Folded);
   end Build_Content_Type;

   function CTE_Image (E : Mime.Content_Transfer_Encoding) return String is
     (case E is
         when Mime.CTE_7bit             => "7bit",
         when Mime.CTE_8bit             => "8bit",
         when Mime.CTE_Binary           => "binary",
         when Mime.CTE_Quoted_Printable => "quoted-printable",
         when Mime.CTE_Base64           => "base64");

   procedure Build_Disposition
     (Tree   : Mime.Mime_Tree;
      Node   : Mime.Node_Reference;
      Ok     : out Boolean;
      Folded : out Line_Store.Bounded_String)
   is
      D    : constant Mime.Content_Disposition := Mime.Disposition (Tree, Node);
      Base : constant String :=
        (case Mime.Kind (D) is
            when Mime.Inline                 => "inline",
            when Mime.Attachment             => "attachment",
            when Mime.Extension_Disposition  => Mime.Extension_Token (D));
      P : Pieces;
   begin
      if Mime.Has_Filename (D) then
         Add_Param (P, "filename", Mime.Filename (D));
      end if;
      if Mime.Has_Size (D) then
         Add_Param (P, "size", Nat_Image (Natural (Mime.Size (D))));
      end if;
      Fold_Structured ("Content-Disposition", Base, P, Ok, Folded);
   end Build_Disposition;

   ---------------------------------------------------------------------------
   --  base64 body size formula (encoded + 76-column wrapping CRLFs)
   ---------------------------------------------------------------------------

   function Base64_Body_Length (Source_Octets : Octet_Count) return Octet_Count is
      E : constant Octet_Count :=
        Octet_Count (B64.Encoded_Length (Natural (Source_Octets)));
      L : Octet_Count;
   begin
      if E = 0 then
         return 0;
      end if;
      L := (E + Octet_Count (Wrap_Col) - 1) / Octet_Count (Wrap_Col);  --  ceil
      return E + 2 * L;
   end Base64_Body_Length;

   --  The serialized body-size estimate for a leaf, from source metadata only
   --  (never reads the content). Sets Force_Non_Exact when the encoding is
   --  content-dependent (quoted-printable).
   function Leaf_Body_Size
     (Encoding : Mime.Content_Transfer_Encoding;
      Src_Size : Size_Estimate;
      Force_Non_Exact : out Boolean) return Size_Estimate
   is
      Has : constant Boolean := Has_Value (Src_Size);
      N   : constant Octet_Count := (if Has then Src_Size.Value else 0);
   begin
      Force_Non_Exact := False;
      case Encoding is
         when Mime.CTE_Base64 =>
            if not Has then
               return (Determinacy => Indeterminate);
            elsif Src_Size.Determinacy = Exact then
               return (Determinacy => Exact, Value => Base64_Body_Length (N));
            else
               return (Determinacy => At_Most, Value => Base64_Body_Length (N));
            end if;
         when Mime.CTE_Quoted_Printable =>
            Force_Non_Exact := True;
            if not Has then
               return (Determinacy => Indeterminate);
            else
               return (Determinacy => At_Most,
                       Value => Octet_Count (QP.Encode_Upper_Bound (Natural (N))));
            end if;
         when Mime.CTE_7bit | Mime.CTE_8bit | Mime.CTE_Binary =>
            return Src_Size;   --  emitted verbatim
      end case;
   end Leaf_Body_Size;

   ---------------------------------------------------------------------------
   --  Combine a leaf size into a running body-size accumulator
   ---------------------------------------------------------------------------

   procedure Accumulate
     (Det : in out Size_Determinacy;
      Val : in out Octet_Count;
      Add : Size_Estimate) is
   begin
      case Add.Determinacy is
         when Indeterminate =>
            Det := Indeterminate;
         when At_Most =>
            if Det /= Indeterminate then
               Det := At_Most;
               Val := Val + Add.Value;
            end if;
         when Exact =>
            if Det /= Indeterminate then
               Val := Val + Add.Value;
            end if;
      end case;
   end Accumulate;

   ---------------------------------------------------------------------------
   --  Run state shared by planning and serializing
   ---------------------------------------------------------------------------

   type Run_State is record
      Emitted    : Octet_Count := 0;
      Body_Det   : Size_Determinacy := Exact;
      Body_Val   : Octet_Count := 0;
      H_Count    : Natural := 0;
      Headers    : Header_Decision_Array := [others => <>];
      E_Count    : Natural := 0;
      Entities   : Entity_Decision_Array := [others => <>];
      Needs_Utf8 : Boolean := False;
      Repeat     : Source_Repeatability := Random_Access;
      Non_Exact  : Boolean := False;
      Failed     : Boolean := False;
      The_Error  : Smtplib.Errors.Error;
      Fail_Path  : Path_Store.Bounded_String := Path_Store.Empty;
   end record;

   function Ser_Error (Key : String) return Smtplib.Errors.Error is
     (Smtplib.Errors.Make
        (Kind        => Smtplib.Errors.Invalid_Input,
         Domain      => Smtplib.Errors.Serialization_Domain,
         Phase       => Smtplib.Errors.Serialization_Phase,
         Message_Key => Key));

   ---------------------------------------------------------------------------
   --  The unified traversal: emits framing to Sink, records decisions, and
   --  either accumulates body sizes (planning) or streams bodies (serialize).
   ---------------------------------------------------------------------------

   procedure Traverse
     (Message  : Msgs.Finalized_Message;
      Headers  : Hdr.Header_Set;
      Tree     : Mime.Mime_Tree;
      Prof     : Serialization_Profile;
      Sink     : in out Smtplib.Protocol.Octet_Sink'Class;
      Planning : Boolean;
      Context  : Serialization_Context;
      St       : in out Run_State)
   is
      -----------------------------------------------------------------------
      --  Byte emission
      -----------------------------------------------------------------------

      procedure Put_Str (S : String) is
         Ok : Boolean;
      begin
         if St.Failed then
            return;
         end if;
         if S'Length = 0 then
            return;
         end if;
         Sink.Put (To_Octets (S), Ok);
         if Ok then
            St.Emitted := St.Emitted + Octet_Count (S'Length);
         else
            St.Failed := True;
            St.The_Error := Ser_Error ("smtplib.serialization.sink-write-failed");
         end if;
      end Put_Str;

      procedure Put_Raw (O : Octet_Array) is
         Ok : Boolean;
      begin
         if St.Failed then
            return;
         end if;
         if O'Length = 0 then
            return;
         end if;
         Sink.Put (O, Ok);
         if Ok then
            St.Emitted := St.Emitted + Octet_Count (O'Length);
         else
            St.Failed := True;
            St.The_Error := Ser_Error ("smtplib.serialization.sink-write-failed");
         end if;
      end Put_Raw;

      procedure Record_Header (Name : String; Encoded : Boolean; Len : Natural) is
      begin
         if St.H_Count < Max_Plan_Headers then
            St.H_Count := St.H_Count + 1;
            St.Headers (St.H_Count) :=
              (Name    => Name_Store.Clamp (Name),
               Encoded => Encoded,
               Length  => Octet_Count (Len));
         end if;
      end Record_Header;

      procedure Emit_Line (Name : String; Folded : String; Encoded : Boolean) is
      begin
         Put_Str (Folded);
         Put_Str (CRLF);
         Record_Header (Name, Encoded, Folded'Length + 2);
      end Emit_Line;

      procedure Emit_Folded_Bs
        (Name : String; Folded : Line_Store.Bounded_String; Encoded : Boolean) is
      begin
         Emit_Line (Name, Line_Store.To_String (Folded), Encoded);
      end Emit_Folded_Bs;

      procedure Fail_Unfoldable is
      begin
         if not St.Failed then
            St.Failed := True;
            St.The_Error :=
              Ser_Error ("smtplib.serialization.unfoldable-header");
         end if;
      end Fail_Unfoldable;

      -----------------------------------------------------------------------
      --  Unstructured header (Subject, custom): encoded words when non-ASCII
      --  under the encoding profiles, else the value split into word tokens.
      -----------------------------------------------------------------------

      procedure Emit_Unstructured (Name, Value : String) is
         Tokens  : Fold.Token_List := Fold.Empty_Token_List;
         Encoded : Boolean := False;
      begin
         if St.Failed then
            return;
         end if;
         if Value /= "" and then not Is_Ascii (Value)
           and then Prof in Strict_Traditional | Modern_Compatible
         then
            Encoded := True;
            declare
               W : constant EW.Word_List := EW.Encode (Value);
            begin
               for I in 1 .. EW.Word_Count (W) loop
                  Tokens := Fold.Add (Tokens, EW.Word (W, I));
               end loop;
            end;
         else
            --  Split on single spaces into atomic word tokens.
            declare
               First : Natural := Value'First;
            begin
               for I in Value'Range loop
                  if Value (I) = ' ' then
                     Tokens := Fold.Add (Tokens, Value (First .. I - 1));
                     First := I + 1;
                  end if;
               end loop;
               Tokens := Fold.Add (Tokens, Value (First .. Value'Last));
            end;
         end if;
         declare
            R : constant Fold.Fold_Result := Fold.Fold (Name, Tokens);
         begin
            if Fold.Is_Success (R) then
               Emit_Line (Name, Fold.Value (R), Encoded);
            else
               Fail_Unfoldable;
            end if;
         end;
      end Emit_Unstructured;

      -----------------------------------------------------------------------
      --  Address-list header
      -----------------------------------------------------------------------

      procedure Emit_Address_List
        (Name  : String;
         List  : Hdr.Address_List) is
         Tokens : Fold.Token_List := Fold.Empty_Token_List;
      begin
         if St.Failed then
            return;
         end if;
         for I in 1 .. Hdr.Count (List) loop
            declare
               A    : constant Addr.Header_Address := Hdr.Element (List, I);
               Tail : constant String := (if I < Hdr.Count (List) then "," else "");
            begin
               Tokens := Fold.Add (Tokens, Render_Address (A, Prof) & Tail);
               if not Addr.Is_Group (A)
                 and then Addr.Requires_Smtputf8 (Addr.Mailbox (Addr.As_Mailbox (A)))
               then
                  St.Needs_Utf8 := True;
               end if;
            end;
         end loop;
         declare
            R : constant Fold.Fold_Result := Fold.Fold (Name, Tokens);
         begin
            if Fold.Is_Success (R) then
               Emit_Line (Name, Fold.Value (R), False);
            else
               Fail_Unfoldable;
            end if;
         end;
      end Emit_Address_List;

      procedure Emit_Mailbox_List
        (Name : String; List : Hdr.Mailbox_List) is
         Tokens : Fold.Token_List := Fold.Empty_Token_List;
      begin
         if St.Failed then
            return;
         end if;
         for I in 1 .. Hdr.Count (List) loop
            declare
               M    : constant Addr.Header_Mailbox := Hdr.Element (List, I);
               Tail : constant String := (if I < Hdr.Count (List) then "," else "");
            begin
               Tokens := Fold.Add (Tokens, Render_Mailbox (M, Prof) & Tail);
               if Addr.Requires_Smtputf8 (Addr.Mailbox (M)) then
                  St.Needs_Utf8 := True;
               end if;
            end;
         end loop;
         declare
            R : constant Fold.Fold_Result := Fold.Fold (Name, Tokens);
         begin
            if Fold.Is_Success (R) then
               Emit_Line (Name, Fold.Value (R), False);
            else
               Fail_Unfoldable;
            end if;
         end;
      end Emit_Mailbox_List;

      procedure Emit_Id_List (Name : String; List : Hdr.Message_Id_List) is
         Tokens : Fold.Token_List := Fold.Empty_Token_List;
      begin
         if St.Failed then
            return;
         end if;
         for I in 1 .. Hdr.Count (List) loop
            declare
               Id : constant Hdr.Message_Id := Hdr.Element (List, I);
            begin
               Tokens := Fold.Add
                 (Tokens, "<" & Hdr.Id_Left (Id) & "@" & Hdr.Id_Right (Id) & ">");
            end;
         end loop;
         declare
            R : constant Fold.Fold_Result := Fold.Fold (Name, Tokens);
         begin
            if Fold.Is_Success (R) then
               Emit_Line (Name, Fold.Value (R), False);
            else
               Fail_Unfoldable;
            end if;
         end;
      end Emit_Id_List;

      -----------------------------------------------------------------------
      --  Message-level header block
      -----------------------------------------------------------------------

      procedure Emit_Message_Headers is
      begin
         --  Date (frozen).
         Emit_Unstructured_Guarded : declare
            Tokens : Fold.Token_List := Fold.Empty_Token_List;
            R      : Fold.Fold_Result;
         begin
            Tokens := Fold.Add (Tokens, Render_Date (Msgs.Finalized_Date (Message)));
            R := Fold.Fold ("Date", Tokens);
            if Fold.Is_Success (R) then
               Emit_Line ("Date", Fold.Value (R), False);
            else
               Fail_Unfoldable;
            end if;
         end Emit_Unstructured_Guarded;

         if Hdr.Has_From (Headers) then
            Emit_Mailbox_List ("From", Hdr.From (Headers));
         end if;
         if Hdr.Has_Sender (Headers) then
            declare
               M      : constant Addr.Header_Mailbox := Hdr.Sender (Headers);
               Tokens : Fold.Token_List := Fold.Empty_Token_List;
               R      : Fold.Fold_Result;
            begin
               Tokens := Fold.Add (Tokens, Render_Mailbox (M, Prof));
               if Addr.Requires_Smtputf8 (Addr.Mailbox (M)) then
                  St.Needs_Utf8 := True;
               end if;
               R := Fold.Fold ("Sender", Tokens);
               if Fold.Is_Success (R) then
                  Emit_Line ("Sender", Fold.Value (R), False);
               else
                  Fail_Unfoldable;
               end if;
            end;
         end if;
         if Hdr.Has_Reply_To (Headers) then
            Emit_Address_List ("Reply-To", Hdr.Reply_To (Headers));
         end if;
         if Hdr.Has_To (Headers) then
            Emit_Address_List ("To", Hdr.To (Headers));
         end if;
         if Hdr.Has_Cc (Headers) then
            Emit_Address_List ("Cc", Hdr.Cc (Headers));
         end if;
         if Hdr.Has_Bcc (Headers) then
            Emit_Address_List ("Bcc", Hdr.Bcc (Headers));
         end if;

         --  Message-ID (frozen).
         declare
            Id     : constant Hdr.Message_Id := Msgs.Finalized_Message_Id (Message);
            Tokens : Fold.Token_List := Fold.Empty_Token_List;
            R      : Fold.Fold_Result;
         begin
            Tokens := Fold.Add
              (Tokens, "<" & Hdr.Id_Left (Id) & "@" & Hdr.Id_Right (Id) & ">");
            R := Fold.Fold ("Message-ID", Tokens);
            if Fold.Is_Success (R) then
               Emit_Line ("Message-ID", Fold.Value (R), False);
            else
               Fail_Unfoldable;
            end if;
         end;

         if Hdr.Has_In_Reply_To (Headers) then
            Emit_Id_List ("In-Reply-To", Hdr.In_Reply_To (Headers));
         end if;
         if Hdr.Has_References (Headers) then
            Emit_Id_List ("References", Hdr.References (Headers));
         end if;
         if Hdr.Has_Subject (Headers) then
            Emit_Unstructured ("Subject", Hdr.Text (Hdr.Subject (Headers)));
            if Prof = Native_Utf8
              and then not Is_Ascii (Hdr.Text (Hdr.Subject (Headers)))
            then
               St.Needs_Utf8 := True;
            end if;
         end if;

         for I in 1 .. Hdr.Custom_Field_Count (Headers) loop
            Emit_Unstructured
              (Hdr.Custom_Field_Name (Headers, I),
               Hdr.Custom_Field_Value (Headers, I));
         end loop;

         for I in 1 .. Hdr.Opaque_Field_Count (Headers) loop
            declare
               Raw : constant String := Hdr.Opaque_Field (Headers, I);
            begin
               Put_Str (Raw);
               Put_Str (CRLF);
               Record_Header ("(opaque)", False, Raw'Length + 2);
            end;
         end loop;

         --  MIME-Version.
         declare
            V : constant String :=
              (if Hdr.Has_Mime_Version (Headers) then
                 Nat_Image (Hdr.Major (Hdr.Mime_Version_Of (Headers))) & "."
                 & Nat_Image (Hdr.Minor (Hdr.Mime_Version_Of (Headers)))
               else "1.0");
            Tokens : constant Fold.Token_List :=
              Fold.Add (Fold.Empty_Token_List, V);
            R      : constant Fold.Fold_Result := Fold.Fold ("MIME-Version", Tokens);
         begin
            if Fold.Is_Success (R) then
               Emit_Line ("MIME-Version", Fold.Value (R), False);
            else
               Fail_Unfoldable;
            end if;
         end;
      end Emit_Message_Headers;

      -----------------------------------------------------------------------
      --  Entity (Content-*) headers for a node
      -----------------------------------------------------------------------

      procedure Emit_Entity_Headers (Node : Mime.Node_Reference) is
         Ok     : Boolean;
         Folded : Line_Store.Bounded_String;
      begin
         if St.Failed then
            return;
         end if;
         Build_Content_Type (Tree, Node, Message, Ok, Folded);
         if Ok then
            Emit_Folded_Bs ("Content-Type", Folded, False);
         else
            Fail_Unfoldable;
            return;
         end if;

         if Mime.Kind (Tree, Node) /= Mime.Multipart_Entity then
            declare
               E      : constant Mime.Content_Transfer_Encoding :=
                 Mime.Encoding (Tree, Node);
               Tokens : constant Fold.Token_List :=
                 Fold.Add (Fold.Empty_Token_List, CTE_Image (E));
               R      : constant Fold.Fold_Result :=
                 Fold.Fold ("Content-Transfer-Encoding", Tokens);
            begin
               if Fold.Is_Success (R) then
                  Emit_Line ("Content-Transfer-Encoding", Fold.Value (R), False);
               else
                  Fail_Unfoldable;
               end if;
            end;
         end if;

         if Mime.Is_Present (Mime.Disposition (Tree, Node)) then
            Build_Disposition (Tree, Node, Ok, Folded);
            if Ok then
               Emit_Folded_Bs ("Content-Disposition", Folded, False);
            else
               Fail_Unfoldable;
               return;
            end if;
         end if;

         if Mime.Has_Content_Id (Tree, Node) then
            declare
               Tokens : constant Fold.Token_List :=
                 Fold.Add (Fold.Empty_Token_List,
                           "<" & Mime.Content_Id (Tree, Node) & ">");
               R      : constant Fold.Fold_Result :=
                 Fold.Fold ("Content-ID", Tokens);
            begin
               if Fold.Is_Success (R) then
                  Emit_Line ("Content-ID", Fold.Value (R), False);
               else
                  Fail_Unfoldable;
               end if;
            end;
         end if;
      end Emit_Entity_Headers;

      -----------------------------------------------------------------------
      --  Leaf body: stream (serialize) or size formula (planning)
      -----------------------------------------------------------------------

      procedure Record_Entity
        (Node : Mime.Node_Reference; Path : String;
         Is_Leaf : Boolean; Enc : Mime.Content_Transfer_Encoding;
         Size : Size_Estimate) is
      begin
         if St.E_Count < Max_Plan_Entities then
            St.E_Count := St.E_Count + 1;
            St.Entities (St.E_Count) :=
              (Node => Node, Path => Path_Store.Clamp (Path),
               Is_Leaf => Is_Leaf, Encoding => Enc, Size => Size);
         end if;
      end Record_Entity;

      procedure Stream_Leaf_Content
        (Node : Mime.Node_Reference; Path : String)
      is
         Enc  : constant Mime.Content_Transfer_Encoding := Mime.Encoding (Tree, Node);
         Ref  : constant Mime.Content_Reference := Mime.Content_Of (Tree, Node);
         Col  : Natural := 0;
         B64S : B64.Encoder_State := B64.New_Encoder;
         QPS  : QP.Encoder_State := QP.New_Encoder (QP.Text_Mode);

         procedure Set_Fail (Key : String; E : Smtplib.Errors.Error) is
         begin
            St.Failed := True;
            St.The_Error := E;
            St.Fail_Path := Path_Store.Clamp (Path);
            pragma Unreferenced (Key);
         end Set_Fail;

         procedure Emit_Wrapped (Chars : String) is
            Buf : String (1 .. Chars'Length + (Chars'Length / Wrap_Col + 1) * 2);
            L   : Natural := 0;
         begin
            for C of Chars loop
               L := L + 1; Buf (L) := C;
               Col := Col + 1;
               if Col = Wrap_Col then
                  L := L + 1; Buf (L) := CRLF (CRLF'First);
                  L := L + 1; Buf (L) := CRLF (CRLF'Last);
                  Col := 0;
               end if;
            end loop;
            Put_Str (Buf (1 .. L));
         end Emit_Wrapped;

         procedure Encode_Chunk (Data : Octet_Array) is
         begin
            case Enc is
               when Mime.CTE_Base64 =>
                  declare
                     Need : constant Natural :=
                       B64.Update_Output_Length (B64S, Data'Length);
                     Out_S : String (1 .. Need);
                     Last  : Natural;
                  begin
                     B64.Update_Encode (B64S, Data, Out_S, Last);
                     Emit_Wrapped (Out_S (1 .. Last));
                  end;
               when Mime.CTE_Quoted_Printable =>
                  declare
                     Out_S : String (1 .. QP.Encode_Upper_Bound (Data'Length));
                     Last  : Natural;
                  begin
                     QP.Update_Encode (QPS, Data, Out_S, Last);
                     Put_Str (Out_S (Out_S'First .. Last));
                  end;
               when others =>
                  Put_Raw (Data);
            end case;
         end Encode_Chunk;

         procedure Finish_Encoding is
         begin
            case Enc is
               when Mime.CTE_Base64 =>
                  declare
                     Out_S : String (1 .. B64.Finish_Output_Length (B64S));
                     Last  : Natural;
                  begin
                     B64.Finish_Encode (B64S, Out_S, Last);
                     Emit_Wrapped (Out_S (1 .. Last));
                  end;
                  if Col > 0 then
                     Put_Str (CRLF);
                     Col := 0;
                  end if;
               when Mime.CTE_Quoted_Printable =>
                  declare
                     Out_S : String (1 .. 16);
                     Last  : Natural;
                  begin
                     QP.Finish_Encode (QPS, Out_S, Last);
                     Put_Str (Out_S (Out_S'First .. Last));
                  end;
               when others =>
                  null;
            end case;
         end Finish_Encoding;

         Open_Res : Src_Pkg.Open_Outcome;
         Buf      : Octet_Array (1 .. Read_Chunk);
         Last     : Natural;
         Status   : Src_Pkg.Read_Outcome;
      begin
         Src_Pkg.Open (Ref.all, Context, Open_Res);
         if Open_Res /= Src_Pkg.Opened then
            Src_Pkg.Close (Ref.all);
            Set_Fail ("open", Src_Pkg.Last_Error (Ref.all));
            return;
         end if;

         loop
            if Clocks.Cancel_Requested (Context) then
               Src_Pkg.Close (Ref.all);
               Set_Fail ("cancel",
                         Ser_Error ("smtplib.serialization.cancelled"));
               return;
            end if;
            if Clocks.Deadline_Reached (Context) then
               Src_Pkg.Close (Ref.all);
               Set_Fail ("deadline",
                         Ser_Error ("smtplib.serialization.deadline-exceeded"));
               return;
            end if;

            Src_Pkg.Read (Ref.all, Buf, Last, Status);
            case Status is
               when Src_Pkg.Data_Available =>
                  Encode_Chunk (Buf (Buf'First .. Last));
                  if St.Failed then
                     Src_Pkg.Close (Ref.all);
                     St.Fail_Path := Path_Store.Clamp (Path);
                     return;
                  end if;
               when Src_Pkg.End_Of_Data =>
                  exit;
               when Src_Pkg.Read_Timed_Out =>
                  Src_Pkg.Close (Ref.all);
                  Set_Fail ("timeout",
                            Ser_Error ("smtplib.serialization.deadline-exceeded"));
                  return;
               when Src_Pkg.Read_Cancelled =>
                  Src_Pkg.Close (Ref.all);
                  Set_Fail ("cancel",
                            Ser_Error ("smtplib.serialization.cancelled"));
                  return;
               when Src_Pkg.Read_Failed =>
                  Src_Pkg.Close (Ref.all);
                  Set_Fail ("read", Src_Pkg.Last_Error (Ref.all));
                  return;
            end case;
         end loop;

         Finish_Encoding;
         Src_Pkg.Close (Ref.all);
         if St.Failed then
            St.Fail_Path := Path_Store.Clamp (Path);
         end if;
      end Stream_Leaf_Content;

      -----------------------------------------------------------------------
      --  Entity body dispatch (recursive for multipart)
      -----------------------------------------------------------------------

      procedure Emit_Entity_Body (Node : Mime.Node_Reference; Path : String);

      procedure Emit_Leaf
        (Node : Mime.Node_Reference; Path : String)
      is
         Enc      : constant Mime.Content_Transfer_Encoding :=
           Mime.Encoding (Tree, Node);
         Ref      : constant Mime.Content_Reference := Mime.Content_Of (Tree, Node);
         Src_Size : constant Size_Estimate := Src_Pkg.Size (Ref.all);
         Rep      : constant Source_Repeatability := Src_Pkg.Repeatability (Ref.all);
         Forced   : Boolean;
         Body_Sz  : constant Size_Estimate :=
           Leaf_Body_Size (Enc, Src_Size, Forced);
      begin
         --  Weakest repeatability across leaves.
         if Rep = Single_Use then
            St.Repeat := Single_Use;
         elsif Rep = Reopenable and then St.Repeat = Random_Access then
            St.Repeat := Reopenable;
         end if;
         if Forced then
            St.Non_Exact := True;
         end if;
         Record_Entity (Node, Path, True, Enc, Body_Sz);

         if Planning then
            Accumulate (St.Body_Det, St.Body_Val, Body_Sz);
         else
            Stream_Leaf_Content (Node, Path);
         end if;
      end Emit_Leaf;

      procedure Emit_Multipart_Body
        (Node : Mime.Node_Reference; Path : String)
      is
         Delim : constant String := Boundary_For (Message, Node);
         N     : constant Natural := Mime.Child_Count (Tree, Node);
      begin
         if Mime.Preamble (Tree, Node)'Length > 0 then
            Put_Str (Mime.Preamble (Tree, Node));
            Put_Str (CRLF);
         end if;
         for I in 1 .. N loop
            declare
               Child : constant Mime.Node_Reference := Mime.Child (Tree, Node, I);
               C_Path : constant String :=
                 (if Path = "/" then "/" & Nat_Image (I)
                  else Path & "/" & Nat_Image (I));
            begin
               if I = 1 then
                  Put_Str ("--" & Delim & CRLF);
               else
                  Put_Str (CRLF & "--" & Delim & CRLF);
               end if;
               Emit_Entity_Headers (Child);
               Put_Str (CRLF);
               Emit_Entity_Body (Child, C_Path);
            end;
            exit when St.Failed;
         end loop;
         Put_Str (CRLF & "--" & Delim & "--" & CRLF);
         if Mime.Epilogue (Tree, Node)'Length > 0 then
            Put_Str (Mime.Epilogue (Tree, Node));
         end if;
      end Emit_Multipart_Body;

      procedure Emit_Entity_Body (Node : Mime.Node_Reference; Path : String) is
      begin
         if St.Failed then
            return;
         end if;
         if Mime.Kind (Tree, Node) = Mime.Multipart_Entity then
            --  Record the multipart node itself (non-leaf).
            Record_Entity (Node, Path, False, Mime.CTE_7bit,
                           (Determinacy => Indeterminate));
            Emit_Multipart_Body (Node, Path);
         else
            Emit_Leaf (Node, Path);
         end if;
      end Emit_Entity_Body;

      Root : constant Mime.Node_Reference := Mime.Root (Tree);
   begin
      Emit_Message_Headers;
      Emit_Entity_Headers (Root);
      Put_Str (CRLF);   --  header / body separator
      Emit_Entity_Body (Root, "/");
   end Traverse;

   ---------------------------------------------------------------------------
   --  Fingerprint (FNV-1a over the plan decisions)
   ---------------------------------------------------------------------------

   procedure Hash_Str (H : in out Plan_Fingerprint; S : String) is
   begin
      for C of S loop
         H := H xor Plan_Fingerprint (Character'Pos (C));
         H := H * 1099511628211;
      end loop;
   end Hash_Str;

   procedure Hash_Nat (H : in out Plan_Fingerprint; N : Natural) is
   begin
      Hash_Str (H, Natural'Image (N));
   end Hash_Nat;

   function Compute_Fingerprint (P : Serialization_Plan) return Plan_Fingerprint is
      H : Plan_Fingerprint := 14695981039346656037;
   begin
      Hash_Nat (H, Serialization_Profile'Pos (P.Profile));
      Hash_Nat (H, Mime.Transport_Class'Pos (P.Transport));
      Hash_Nat (H, Boolean'Pos (P.Needs_Utf8));
      Hash_Nat (H, Boolean'Pos (P.Restricted));
      Hash_Nat (H, Source_Repeatability'Pos (P.Repeat));
      Hash_Nat (H, Size_Determinacy'Pos (P.Size.Determinacy));
      if Has_Value (P.Size) then
         Hash_Str (H, Octet_Count'Image (P.Size.Value));
      end if;
      for I in 1 .. P.H_Count loop
         Hash_Str (H, Name_Store.To_String (P.Headers (I).Name));
         Hash_Nat (H, Boolean'Pos (P.Headers (I).Encoded));
         Hash_Str (H, Octet_Count'Image (P.Headers (I).Length));
      end loop;
      for I in 1 .. P.E_Count loop
         Hash_Nat (H, P.Entities (I).Node);
         Hash_Str (H, Path_Store.To_String (P.Entities (I).Path));
         Hash_Nat (H, Boolean'Pos (P.Entities (I).Is_Leaf));
         Hash_Nat (H, Mime.Content_Transfer_Encoding'Pos (P.Entities (I).Encoding));
         Hash_Nat (H, Size_Determinacy'Pos (P.Entities (I).Size.Determinacy));
      end loop;
      return H;
   end Compute_Fingerprint;

   ---------------------------------------------------------------------------
   --  Planning
   ---------------------------------------------------------------------------

   --  A measuring sink that only counts (framing bytes during planning).
   type Measure_Sink is new Smtplib.Protocol.Octet_Sink with record
      N : Octet_Count := 0;
   end record;

   overriding procedure Put
     (Sink : in out Measure_Sink; Data : Octet_Array; Ok : out Boolean);

   overriding procedure Put
     (Sink : in out Measure_Sink; Data : Octet_Array; Ok : out Boolean) is
   begin
      Sink.N := Sink.N + Octet_Count (Data'Length);
      Ok := True;
   end Put;

   function Plan
     (Message : Msgs.Finalized_Message;
      Profile : Serialization_Profile := Default_Profile;
      Limits  : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Plan_Outcome
   is
      Headers : constant Hdr.Header_Set := Msgs.Fields (Message);
      Tree    : constant Mime.Mime_Tree := Msgs.Body_Tree (Message);
      Sink    : Measure_Sink;
      St      : Run_State;
      P       : Serialization_Plan;
   begin
      Traverse (Message, Headers, Tree, Profile, Sink, Planning => True,
                Context => Default_Context, St => St);

      if St.Failed then
         return (Ok => False, The_Error => St.The_Error);
      end if;

      --  Framing size is exact (St.Emitted); combine with the body accumulator.
      P.Present    := True;
      P.Profile    := Profile;
      P.Transport  := Mime.Transport_Requirement (Tree);
      P.Needs_Utf8 := St.Needs_Utf8
                      or else Mime.Requires_Smtputf8 (Tree);
      P.Repeat     := St.Repeat;
      P.Restricted := Hdr.Is_Transformation_Restricted (Headers);
      P.H_Count    := St.H_Count;
      P.Headers    := St.Headers;
      P.E_Count    := St.E_Count;
      P.Entities   := St.Entities;

      if St.Body_Det = Indeterminate then
         P.Size := (Determinacy => Indeterminate);
      elsif St.Body_Det = At_Most then
         P.Size := (Determinacy => At_Most, Value => St.Emitted + St.Body_Val);
      else
         P.Size := (Determinacy => Exact, Value => St.Emitted + St.Body_Val);
      end if;

      if P.Size.Determinacy /= Exact then
         P.Notes := Smtplib.Results.Append
           (P.Notes,
            Smtplib.Results.Make_Warning
              (Smtplib.Results.Exact_Size_Unavailable));
      end if;

      --  Enforce the configured serialized-size bound when the size is known.
      if Has_Value (P.Size)
        and then P.Size.Value >
                 Octet_Count (Limits.Max_Message_Size)
      then
         return (Ok => False,
                 The_Error => Ser_Error ("smtplib.serialization.message-too-large"));
      end if;

      P.Print := Compute_Fingerprint (P);
      return (Ok => True, The_Value => P);
   end Plan;

   ---------------------------------------------------------------------------
   --  Serializing
   ---------------------------------------------------------------------------

   procedure Serialize
     (Message : Msgs.Finalized_Message;
      Plan    : Serialization_Plan;
      Sink    : in out Smtplib.Protocol.Octet_Sink'Class;
      Context : Serialization_Context := Default_Context;
      Outcome : out Serialize_Outcome)
   is
      Headers : constant Hdr.Header_Set := Msgs.Fields (Message);
      Tree    : constant Mime.Mime_Tree := Msgs.Body_Tree (Message);
      St      : Run_State;
   begin
      Traverse (Message, Headers, Tree, Plan.Profile, Sink, Planning => False,
                Context => Context, St => St);

      if St.Failed then
         Outcome :=
           (Ok => False, The_Error => St.The_Error,
            Written => St.Emitted, Fail_Path => St.Fail_Path);
         return;
      end if;

      --  SER-002: verify the produced count against the plan's exact size.
      if Plan.Size.Determinacy = Exact
        and then St.Emitted /= Plan.Size.Value
      then
         Outcome :=
           (Ok => False,
            The_Error => Ser_Error ("smtplib.serialization.size-mismatch"),
            Written => St.Emitted, Fail_Path => St.Fail_Path);
         return;
      end if;

      Outcome :=
        (Ok => True, The_Error => Ser_Error ("smtplib.serialization.ok"),
         Written => St.Emitted, Fail_Path => Path_Store.Empty);
   end Serialize;

   ---------------------------------------------------------------------------
   --  Accessors
   ---------------------------------------------------------------------------

   function Profile (Plan : Serialization_Plan) return Serialization_Profile is
     (Plan.Profile);

   function Serialized_Size (Plan : Serialization_Plan) return Size_Estimate is
     (Plan.Size);

   function Is_Exact_Size (Plan : Serialization_Plan) return Boolean is
     (Plan.Size.Determinacy = Exact);

   function Exact_Size (Plan : Serialization_Plan) return Octet_Count is
     (Plan.Size.Value);

   function Transport_Requirement
     (Plan : Serialization_Plan) return Mime.Transport_Class is (Plan.Transport);

   function Requires_8bitmime (Plan : Serialization_Plan) return Boolean is
     (Plan.Transport = Mime.Eight_Bit);

   function Requires_Binarymime (Plan : Serialization_Plan) return Boolean is
     (Plan.Transport = Mime.Binary);

   function Requires_Smtputf8 (Plan : Serialization_Plan) return Boolean is
     (Plan.Needs_Utf8);

   function Source_Repeatability_Summary
     (Plan : Serialization_Plan) return Source_Repeatability is (Plan.Repeat);

   function Is_Repeatable (Plan : Serialization_Plan) return Boolean is
     (Plan.Repeat in Reopenable | Random_Access);

   function Is_Transformation_Restricted
     (Plan : Serialization_Plan) return Boolean is (Plan.Restricted);

   function Warnings
     (Plan : Serialization_Plan) return Smtplib.Results.Warning_List is
     (Plan.Notes);

   function Fingerprint (Plan : Serialization_Plan) return Plan_Fingerprint is
     (Plan.Print);

   function Fingerprint_Image (Plan : Serialization_Plan) return String is
      Digits_L : constant String := "0123456789abcdef";
      R        : String (1 .. 16);
      V        : Plan_Fingerprint := Plan.Print;
   begin
      for I in reverse 1 .. 16 loop
         R (I) := Digits_L (Natural (V mod 16) + 1);
         V := V / 16;
      end loop;
      return R;
   end Fingerprint_Image;

   function Header_Decision_Count (Plan : Serialization_Plan) return Natural is
     (Plan.H_Count);

   function Header_Name
     (Plan : Serialization_Plan; Index : Positive) return String is
     (Name_Store.To_String (Plan.Headers (Index).Name));

   function Header_Uses_Encoded_Words
     (Plan : Serialization_Plan; Index : Positive) return Boolean is
     (Plan.Headers (Index).Encoded);

   function Header_Byte_Length
     (Plan : Serialization_Plan; Index : Positive) return Octet_Count is
     (Plan.Headers (Index).Length);

   function Entity_Count (Plan : Serialization_Plan) return Natural is
     (Plan.E_Count);

   function Entity_Node
     (Plan : Serialization_Plan; Index : Positive) return Mime.Node_Reference is
     (Plan.Entities (Index).Node);

   function Entity_Path
     (Plan : Serialization_Plan; Index : Positive) return String is
     (Path_Store.To_String (Plan.Entities (Index).Path));

   function Entity_Is_Leaf
     (Plan : Serialization_Plan; Index : Positive) return Boolean is
     (Plan.Entities (Index).Is_Leaf);

   function Entity_Encoding
     (Plan : Serialization_Plan; Index : Positive)
      return Mime.Content_Transfer_Encoding is
     (Plan.Entities (Index).Encoding);

   function Entity_Size
     (Plan : Serialization_Plan; Index : Positive) return Size_Estimate is
     (Plan.Entities (Index).Size);

   ---------------------------------------------------------------------------
   --  Outcomes
   ---------------------------------------------------------------------------

   function Is_Success (Outcome : Plan_Outcome) return Boolean is (Outcome.Ok);

   function Value (Outcome : Plan_Outcome) return Serialization_Plan is
     (Outcome.The_Value);

   function Error (Outcome : Plan_Outcome) return Smtplib.Errors.Error is
     (Outcome.The_Error);

   function Is_Success (Outcome : Serialize_Outcome) return Boolean is
     (Outcome.Ok);

   function Error (Outcome : Serialize_Outcome) return Smtplib.Errors.Error is
     (Outcome.The_Error);

   function Bytes_Written (Outcome : Serialize_Outcome) return Octet_Count is
     (Outcome.Written);

   function Failing_Entity_Path (Outcome : Serialize_Outcome) return String is
     (Path_Store.To_String (Outcome.Fail_Path));

end Smtplib.Serialization;

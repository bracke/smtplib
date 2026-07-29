--  Smtplib.Mime -- implementation of the immutable bounded MIME entity tree.
--
--  The tree is a flat node arena. Combining constructors (Make_Multipart) copy
--  their child sub-trees into a fresh arena, shifting every internal node
--  reference by the child's placement offset, then append the new parent node
--  last and point it at the shifted child roots. Because a parent can only refer
--  to nodes that already exist below it, the arena is acyclic by construction
--  (invariant MIME-001) and child order is exactly preserved (invariant
--  MIME-002). All failures are structured error values (CORE-001).

package body Smtplib.Mime is

   package Err renames Smtplib.Errors;

   ---------------------------------------------------------------------------
   --  Error helpers
   ---------------------------------------------------------------------------

   function Fail (Kind : Err.Error_Kind; Key : String) return Err.Error is
     (Err.Make
        (Kind        => Kind,
         Domain      => Err.Message_Domain,
         Phase       => Err.Preparation_Phase,
         Message_Key => Key));

   function Invalid (Key : String) return Err.Error is
     (Fail (Err.Invalid_Input, Key));

   function Over_Limit (Key : String) return Err.Error is
     (Fail (Err.Limit_Exceeded, Key));

   --  A default-initialized Header_Date placeholder (see the spec). Never read
   --  unless a disposition's Has_*-date flag is set.
   function No_Date return Smtplib.Headers.Header_Date is
      D : Smtplib.Headers.Header_Date;
   begin
      return D;
   end No_Date;

   ---------------------------------------------------------------------------
   --  ASCII / token / text primitives (no C-locale dependency)
   ---------------------------------------------------------------------------

   function To_Lower (C : Character) return Character is
     (if C in 'A' .. 'Z'
      then Character'Val (Character'Pos (C) + 32) else C);

   function Ci_Equal (Left, Right : String) return Boolean is
   begin
      if Left'Length /= Right'Length then
         return False;
      end if;
      declare
         R : Integer := Right'First;
      begin
         for L in Left'Range loop
            if To_Lower (Left (L)) /= To_Lower (Right (R)) then
               return False;
            end if;
            R := R + 1;
         end loop;
      end;
      return True;
   end Ci_Equal;

   --  RFC 2045 tspecials -- the characters a token may NOT contain.
   function Is_Tspecial (C : Character) return Boolean is
     (C in '(' | ')' | '<' | '>' | '@' | ',' | ';' | ':' | '\' | '"'
         | '/' | '[' | ']' | '?' | '=');

   --  An RFC 2045 token character: printable ASCII, not space, not a tspecial.
   function Is_Token_Char (C : Character) return Boolean is
     (C in '!' .. '~' and then not Is_Tspecial (C));

   --  A non-empty RFC 2045 token.
   function Is_Token (S : String) return Boolean is
   begin
      if S'Length = 0 then
         return False;
      end if;
      for C of S loop
         if not Is_Token_Char (C) then
            return False;
         end if;
      end loop;
      return True;
   end Is_Token;

   --  A control octet forbidden in semantic text (C0 controls and DEL).
   function Is_Control (C : Character) return Boolean is
     (Character'Pos (C) < 32 or else Character'Pos (C) = 127);

   function Has_Non_Ascii (S : String) return Boolean is
   begin
      for C of S loop
         if Character'Pos (C) >= 128 then
            return True;
         end if;
      end loop;
      return False;
   end Has_Non_Ascii;

   --  Minimal UTF-8 well-formedness check (no overlong / surrogate acceptance).
   function Is_Valid_Utf8 (S : String) return Boolean is
      I    : Integer := S'First;
      B    : Natural;
      Need : Natural;
   begin
      while I <= S'Last loop
         B := Character'Pos (S (I));
         if B < 16#80# then
            Need := 0;
         elsif B in 16#C2# .. 16#DF# then
            Need := 1;
         elsif B in 16#E0# .. 16#EF# then
            Need := 2;
         elsif B in 16#F0# .. 16#F4# then
            Need := 3;
         else
            return False;  --  bare continuation or invalid lead byte
         end if;
         for K in 1 .. Need loop
            if I + K > S'Last then
               return False;
            end if;
            if Character'Pos (S (I + K)) not in 16#80# .. 16#BF# then
               return False;
            end if;
         end loop;
         I := I + Need + 1;
      end loop;
      return True;
   end Is_Valid_Utf8;

   --  Whether S is valid semantic UTF-8 text carrying no control octet.
   function Is_Clean_Utf8 (S : String) return Boolean is
   begin
      for C of S loop
         if Is_Control (C) then
            return False;
         end if;
      end loop;
      return Is_Valid_Utf8 (S);
   end Is_Clean_Utf8;

   --  Printable ASCII (space through tilde), no control.
   function Is_Ascii_Print (S : String) return Boolean is
   begin
      for C of S loop
         if C not in ' ' .. '~' then
            return False;
         end if;
      end loop;
      return True;
   end Is_Ascii_Print;

   --  A language tag: non-empty ASCII letters / digits / hyphen.
   function Is_Language_Tag (S : String) return Boolean is
   begin
      if S'Length = 0 then
         return False;
      end if;
      for C of S loop
         if C not in 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '-' then
            return False;
         end if;
      end loop;
      return True;
   end Is_Language_Tag;

   --  A Content-ID (angle-bracket-less): non-empty printable ASCII with no
   --  space, angle bracket, control, or line break.
   function Is_Content_Id (S : String) return Boolean is
   begin
      if S'Length = 0 then
         return False;
      end if;
      for C of S loop
         if C not in '!' .. '~' or else C in '<' | '>' then
            return False;
         end if;
      end loop;
      return True;
   end Is_Content_Id;

   ---------------------------------------------------------------------------
   --  Limits
   ---------------------------------------------------------------------------

   function To_Positive (V : Smtplib.Limits.Limit_Value) return Positive is
      use type Smtplib.Limits.Limit_Value;
   begin
      if V >= Smtplib.Limits.Limit_Value (Positive'Last) then
         return Positive'Last;
      else
         return Positive (V);
      end if;
   end To_Positive;

   function Limits_From
     (Limits : Smtplib.Limits.Resource_Limits) return Mime_Limits is
     (Max_Depth       => To_Positive (Limits.Max_Mime_Depth),
      Max_Parts       => To_Positive (Limits.Max_Total_Mime_Parts),
      Max_Children    => To_Positive (Limits.Max_Multipart_Children),
      Max_Attachments => To_Positive (Limits.Max_Attachments),
      Max_Parameters  => To_Positive (Limits.Max_Parameters_Per_Field));

   --  Effective caps: the configured limit clamped to the storage ceiling.
   function Eff_Parts (L : Mime_Limits) return Positive is
     (Positive'Min (L.Max_Parts, Max_Nodes));

   function Eff_Children (L : Mime_Limits) return Positive is
     (Positive'Min (L.Max_Children, Max_Children_Storage));

   function Eff_Depth (L : Mime_Limits) return Positive is
     (Positive'Min (L.Max_Depth, Max_Depth_Storage));

   function Eff_Attach (L : Mime_Limits) return Positive is
     (Positive'Min (L.Max_Attachments, Max_Attach_Storage));

   function Eff_Params (L : Mime_Limits) return Positive is
     (Positive'Min (L.Max_Parameters, Max_Params_Storage));

   ---------------------------------------------------------------------------
   --  Content parameter
   ---------------------------------------------------------------------------

   function Is_Success (R : Parameter_Result) return Boolean is (R.Ok);

   function Value (R : Parameter_Result) return Content_Parameter is
     (R.The_Value);

   function Error (R : Parameter_Result) return Err.Error is (R.The_Error);

   function Make_Parameter
     (Name           : String;
      Value          : String;
      Language       : String := "";
      Ascii_Fallback : String := "") return Parameter_Result
   is
      P         : Content_Parameter;
      Non_Ascii : Boolean;
   begin
      if not Is_Token (Name) or else Name'Length > Max_Param_Name_Storage then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.invalid-parameter-name"));
      end if;
      if not Is_Clean_Utf8 (Value) or else Value'Length > Max_Param_Value_Storage
      then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.invalid-parameter-value"));
      end if;
      if Language /= "" and then
        (not Is_Language_Tag (Language)
         or else Language'Length > Max_Param_Lang_Storage)
      then
         return (Ok => False,
                 The_Error =>
                   Invalid ("smtplib.mime.invalid-parameter-language"));
      end if;
      if Ascii_Fallback /= "" and then
        (not Is_Ascii_Print (Ascii_Fallback)
         or else Ascii_Fallback'Length > Max_Param_Fb_Storage)
      then
         return (Ok => False,
                 The_Error =>
                   Invalid ("smtplib.mime.invalid-parameter-fallback"));
      end if;

      Non_Ascii := Has_Non_Ascii (Value);

      P.Name         := PName_Store.Of_String (Name);
      P.Value        := PValue_Store.Of_String (Value);
      P.Has_Lang     := Language /= "";
      P.Has_Fb       := Ascii_Fallback /= "";
      if P.Has_Lang then
         P.Lang := PLang_Store.Of_String (Language);
      end if;
      if P.Has_Fb then
         P.Fallback := PFb_Store.Of_String (Ascii_Fallback);
      end if;
      P.Non_Ascii    := Non_Ascii;
      P.Ext_Encoding := Non_Ascii or else P.Has_Lang;
      P.Continuation := Value'Length > Continuation_Threshold;
      if P.Continuation then
         P.Segments :=
           Positive ((Value'Length + Continuation_Seg_Size - 1)
                     / Continuation_Seg_Size);
      else
         P.Segments := 1;
      end if;
      return (Ok => True, The_Value => P);
   end Make_Parameter;

   function Parameter_Name (P : Content_Parameter) return String is
     (PName_Store.To_String (P.Name));

   function Parameter_Value (P : Content_Parameter) return String is
     (PValue_Store.To_String (P.Value));

   function Has_Language (P : Content_Parameter) return Boolean is (P.Has_Lang);

   function Language (P : Content_Parameter) return String is
     (PLang_Store.To_String (P.Lang));

   function Has_Fallback (P : Content_Parameter) return Boolean is (P.Has_Fb);

   function Ascii_Fallback (P : Content_Parameter) return String is
     (PFb_Store.To_String (P.Fallback));

   function Is_Non_Ascii (P : Content_Parameter) return Boolean is
     (P.Non_Ascii);

   function Needs_Extended_Encoding (P : Content_Parameter) return Boolean is
     (P.Ext_Encoding);

   function Needs_Continuation (P : Content_Parameter) return Boolean is
     (P.Continuation);

   function Continuation_Segments (P : Content_Parameter) return Positive is
     (P.Segments);

   ---------------------------------------------------------------------------
   --  Media type
   ---------------------------------------------------------------------------

   function Is_Success (R : Media_Result) return Boolean is (R.Ok);
   function Value (R : Media_Result) return Media_Type is (R.The_Value);
   function Error (R : Media_Result) return Err.Error is (R.The_Error);

   function Make_Media_Type
     (Main_Type : String;
      Sub_Type  : String) return Media_Result
   is
      MT : Media_Type;
   begin
      if not Is_Token (Main_Type) or else not Is_Token (Sub_Type)
        or else Main_Type'Length > Max_Token_Storage
        or else Sub_Type'Length > Max_Token_Storage
      then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.invalid-media-type"));
      end if;
      MT.Main := Token_Store.Of_String (Main_Type);
      MT.Sub  := Token_Store.Of_String (Sub_Type);
      return (Ok => True, The_Value => MT);
   end Make_Media_Type;

   function With_Parameter
     (MT        : Media_Type;
      Parameter : Content_Parameter;
      Limits    : Mime_Limits := Default_Mime_Limits) return Media_Type
   is
      Result : Media_Type := MT;
   begin
      if Result.Count < Eff_Params (Limits) then
         Result.Count := Result.Count + 1;
         Result.Params (Result.Count) := Parameter;
      end if;
      return Result;
   end With_Parameter;

   function Main_Type (MT : Media_Type) return String is
     (Token_Store.To_String (MT.Main));

   function Sub_Type (MT : Media_Type) return String is
     (Token_Store.To_String (MT.Sub));

   function Is_Multipart (MT : Media_Type) return Boolean is
     (Ci_Equal (Main_Type (MT), "multipart"));

   function Is_Message (MT : Media_Type) return Boolean is
     (Ci_Equal (Main_Type (MT), "message"));

   function Is_Text (MT : Media_Type) return Boolean is
     (Ci_Equal (Main_Type (MT), "text"));

   function Multipart_Kind (MT : Media_Type) return Multipart_Subtype is
   begin
      if not Is_Multipart (MT) then
         return Other_Subtype;
      end if;
      declare
         S : constant String := Sub_Type (MT);
      begin
         if Ci_Equal (S, "mixed") then
            return Mixed;
         elsif Ci_Equal (S, "alternative") then
            return Alternative;
         elsif Ci_Equal (S, "related") then
            return Related;
         elsif Ci_Equal (S, "digest") then
            return Digest;
         elsif Ci_Equal (S, "parallel") then
            return Parallel;
         else
            return Other_Subtype;
         end if;
      end;
   end Multipart_Kind;

   function Same_Type (Left, Right : Media_Type) return Boolean is
     (Ci_Equal (Main_Type (Left), Main_Type (Right))
      and then Ci_Equal (Sub_Type (Left), Sub_Type (Right)));

   function Parameter_Count (MT : Media_Type) return Natural is (MT.Count);

   function Parameter
     (MT : Media_Type; Index : Positive) return Content_Parameter is
     (MT.Params (Index));

   function Has_Parameter (MT : Media_Type; Name : String) return Boolean is
   begin
      for I in 1 .. MT.Count loop
         if Ci_Equal (Parameter_Name (MT.Params (I)), Name) then
            return True;
         end if;
      end loop;
      return False;
   end Has_Parameter;

   --  Build a known-valid media type from literal tokens (conveniences only).
   function Raw (Main_Type, Sub_Type : String) return Media_Type is
     (Value (Make_Media_Type (Main_Type, Sub_Type)));

   --  Attach a known-valid charset parameter (conveniences only).
   function With_Charset (MT : Media_Type; Charset : String) return Media_Type is
      R : constant Parameter_Result := Make_Parameter ("charset", Charset);
   begin
      if Is_Success (R) then
         return With_Parameter (MT, Value (R));
      else
         return MT;
      end if;
   end With_Charset;

   function Text_Plain (Charset : String := "utf-8") return Media_Type is
     (With_Charset (Raw ("text", "plain"), Charset));

   function Text_Html (Charset : String := "utf-8") return Media_Type is
     (With_Charset (Raw ("text", "html"), Charset));

   function Application_Octet_Stream return Media_Type is
     (Raw ("application", "octet-stream"));

   function Message_Rfc822 return Media_Type is (Raw ("message", "rfc822"));
   function Message_Global return Media_Type is (Raw ("message", "global"));
   function Multipart_Mixed return Media_Type is (Raw ("multipart", "mixed"));
   function Multipart_Alternative return Media_Type is
     (Raw ("multipart", "alternative"));
   function Multipart_Related return Media_Type is (Raw ("multipart", "related"));
   function Multipart_Digest return Media_Type is (Raw ("multipart", "digest"));
   function Multipart_Parallel return Media_Type is
     (Raw ("multipart", "parallel"));

   ---------------------------------------------------------------------------
   --  Content disposition
   ---------------------------------------------------------------------------

   function Is_Success (R : Disposition_Result) return Boolean is (R.Ok);
   function Value (R : Disposition_Result) return Content_Disposition is
     (R.The_Value);
   function Error (R : Disposition_Result) return Err.Error is (R.The_Error);

   --  Whether Name is a safe presentation filename: valid clean UTF-8 with no
   --  path separator and no ".." traversal segment.
   function Is_Safe_Filename (Name : String) return Boolean is
   begin
      if not Is_Clean_Utf8 (Name) then
         return False;
      end if;
      for C of Name loop
         if C = '/' or else C = '\' then
            return False;
         end if;
      end loop;
      --  Reject a bare traversal segment.
      if Name = ".." or else Name = "." then
         return False;
      end if;
      return True;
   end Is_Safe_Filename;

   function Make_Disposition
     (Kind             : Disposition_Kind;
      Filename         : String := "";
      Ext_Token        : String := "";
      Has_Size         : Boolean := False;
      Size             : Content_Size := 0;
      Has_Creation     : Boolean := False;
      Creation         : Smtplib.Headers.Header_Date := No_Date;
      Has_Modification : Boolean := False;
      Modification     : Smtplib.Headers.Header_Date := No_Date)
      return Disposition_Result
   is
      D : Content_Disposition;
   begin
      if Filename /= "" then
         if Filename'Length > Max_Filename_Storage then
            return (Ok => False,
                    The_Error => Invalid ("smtplib.mime.invalid-filename"));
         end if;
         --  Path separators (or a traversal segment) mean a caller tried to
         --  smuggle a filesystem path through presentation metadata.
         for C of Filename loop
            if C = '/' or else C = '\' then
               return (Ok => False,
                       The_Error =>
                         Invalid ("smtplib.mime.filename-is-path"));
            end if;
         end loop;
         if not Is_Safe_Filename (Filename) then
            return (Ok => False,
                    The_Error => Invalid ("smtplib.mime.invalid-filename"));
         end if;
      end if;

      if Kind = Extension_Disposition then
         if not Is_Token (Ext_Token)
           or else Ext_Token'Length > Max_Token_Storage
         then
            return (Ok => False,
                    The_Error =>
                      Invalid ("smtplib.mime.invalid-disposition-token"));
         end if;
      end if;

      D.Present  := True;
      D.Kind     := Kind;
      if Kind = Extension_Disposition then
         D.Ext_Token := Token_Store.Of_String (Ext_Token);
      end if;
      D.Has_Filename := Filename /= "";
      if D.Has_Filename then
         D.Filename := Filename_Store.Of_String (Filename);
      end if;
      D.Has_Size         := Has_Size;
      D.Size             := Size;
      D.Has_Creation     := Has_Creation;
      D.Creation         := Creation;
      D.Has_Modification := Has_Modification;
      D.Modification     := Modification;
      return (Ok => True, The_Value => D);
   end Make_Disposition;

   function Is_Present (D : Content_Disposition) return Boolean is (D.Present);
   function Kind (D : Content_Disposition) return Disposition_Kind is (D.Kind);
   function Has_Filename (D : Content_Disposition) return Boolean is
     (D.Has_Filename);
   function Filename (D : Content_Disposition) return String is
     (Filename_Store.To_String (D.Filename));
   function Extension_Token (D : Content_Disposition) return String is
     (Token_Store.To_String (D.Ext_Token));
   function Has_Size (D : Content_Disposition) return Boolean is (D.Has_Size);
   function Size (D : Content_Disposition) return Content_Size is (D.Size);
   function Has_Creation_Date (D : Content_Disposition) return Boolean is
     (D.Has_Creation);
   function Creation_Date
     (D : Content_Disposition) return Smtplib.Headers.Header_Date is (D.Creation);
   function Has_Modification_Date (D : Content_Disposition) return Boolean is
     (D.Has_Modification);
   function Modification_Date
     (D : Content_Disposition) return Smtplib.Headers.Header_Date is
     (D.Modification);

   ---------------------------------------------------------------------------
   --  Building entities
   ---------------------------------------------------------------------------

   function Is_Success (R : Build_Result) return Boolean is (R.Ok);
   function Value (R : Build_Result) return Mime_Tree is (R.The_Value);
   function Error (R : Build_Result) return Err.Error is (R.The_Error);

   --  Whether a disposition contributes an attachment.
   function Is_Attachment (D : Content_Disposition) return Natural is
     (if D.Present and then D.Kind = Attachment then 1 else 0);

   --  Build a single-node (leaf) tree of the given kind.
   function Make_Leaf
     (Node_Kind   : Entity_Kind;
      Media       : Media_Type;
      Encoding    : Content_Transfer_Encoding;
      Content     : Content_Reference;
      Disposition : Content_Disposition;
      Content_Id  : String;
      Limits      : Mime_Limits) return Build_Result
   is
      T : Mime_Tree;
      N : Node_Record (Node_Kind);
   begin
      if Content_Id /= "" and then not Is_Content_Id (Content_Id) then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.invalid-content-id"));
      end if;
      if Content_Id'Length > Max_Content_Id_Storage then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.invalid-content-id"));
      end if;
      --  A single leaf always fits: Eff_Parts is Positive (>= 1) and the arena
      --  has capacity for at least one node.
      pragma Assert (Eff_Parts (Limits) >= 1);

      N.Media    := Media;
      N.Disp     := Disposition;
      N.Encoding := Encoding;
      N.Content  := Content;
      N.Has_Cid  := Content_Id /= "";
      if N.Has_Cid then
         N.Cid := Cid_Store.Of_String (Content_Id);
      end if;

      T.Count       := 1;
      T.Root        := 1;
      T.Tree_Depth  := 1;
      T.Attachments := Is_Attachment (Disposition);
      T.Nodes (1)   := N;
      return (Ok => True, The_Value => T);
   end Make_Leaf;

   function Make_Discrete
     (Media       : Media_Type;
      Encoding    : Content_Transfer_Encoding;
      Content     : not null Content_Reference;
      Disposition : Content_Disposition := No_Disposition;
      Content_Id  : String := "";
      Limits      : Mime_Limits := Default_Mime_Limits) return Build_Result is
     (Make_Leaf (Discrete_Entity, Media, Encoding, Content,
                 Disposition, Content_Id, Limits));

   function Make_Encapsulated
     (Media       : Media_Type;
      Encoding    : Content_Transfer_Encoding;
      Nested      : not null Content_Reference;
      Disposition : Content_Disposition := No_Disposition;
      Content_Id  : String := "";
      Limits      : Mime_Limits := Default_Mime_Limits) return Build_Result is
   begin
      if not Is_Message (Media) then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.not-message-type"));
      end if;
      return Make_Leaf (Encapsulated_Entity, Media, Encoding, Nested,
                        Disposition, Content_Id, Limits);
   end Make_Encapsulated;

   function Make_Multipart
     (Media            : Media_Type;
      Children         : Tree_Array;
      Preamble         : String := "";
      Epilogue         : String := "";
      Start_Content_Id : String := "";
      Limits           : Mime_Limits := Default_Mime_Limits) return Build_Result
   is
      Total_Nodes : Natural := 1;    --  the multipart node itself
      Max_Child_D : Natural := 0;
      Attach      : Natural := 0;
   begin
      if not Is_Multipart (Media) then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.not-multipart"));
      end if;
      if Children'Length = 0 then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.no-children"));
      end if;
      if Multipart_Kind (Media) = Alternative and then Children'Length < 2 then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.alternative-needs-two"));
      end if;
      if Children'Length > Eff_Children (Limits) then
         return (Ok => False,
                 The_Error => Over_Limit ("smtplib.mime.too-many-children"));
      end if;
      if Preamble'Length > Max_Text_Storage
        or else Epilogue'Length > Max_Text_Storage
        or else not Is_Clean_Utf8 (Preamble)
        or else not Is_Clean_Utf8 (Epilogue)
      then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.invalid-multipart-text"));
      end if;
      if Start_Content_Id /= "" and then not Is_Content_Id (Start_Content_Id)
      then
         return (Ok => False,
                 The_Error => Invalid ("smtplib.mime.invalid-content-id"));
      end if;

      for C of Children loop
         Total_Nodes := Total_Nodes + C.Count;
         Max_Child_D := Natural'Max (Max_Child_D, C.Tree_Depth);
         Attach      := Attach + C.Attachments;
      end loop;

      if Total_Nodes > Eff_Parts (Limits) then
         return (Ok => False,
                 The_Error => Over_Limit ("smtplib.mime.too-many-parts"));
      end if;
      if 1 + Max_Child_D > Eff_Depth (Limits) then
         return (Ok => False,
                 The_Error => Over_Limit ("smtplib.mime.depth-exceeded"));
      end if;
      if Attach > Eff_Attach (Limits) then
         return (Ok => False,
                 The_Error => Over_Limit ("smtplib.mime.too-many-attachments"));
      end if;

      declare
         T     : Mime_Tree;
         Pos   : Node_Index := 0;
         Roots : array (1 .. Children'Length) of Node_Index :=
           [others => 0];
         Idx   : Natural := 0;
         Root  : Node_Record (Multipart_Entity);
      begin
         --  Copy each child arena in order, shifting internal references by the
         --  running placement offset. Child order is preserved (MIME-002).
         for C of Children loop
            Idx := Idx + 1;
            declare
               Offset : constant Node_Index := Pos;
            begin
               for J in 1 .. C.Count loop
                  declare
                     N : Node_Record := C.Nodes (J);
                  begin
                     if N.Kind = Multipart_Entity then
                        for K in 1 .. N.Kids loop
                           N.Children (K) := N.Children (K) + Offset;
                        end loop;
                     end if;
                     Pos := Pos + 1;
                     T.Nodes (Pos) := N;
                  end;
               end loop;
               Roots (Idx) := C.Root + Offset;
            end;
         end loop;

         --  Resolve the multipart/related start selector against direct
         --  children now that their roots are known.
         if Start_Content_Id /= "" then
            declare
               Found : Boolean := False;
            begin
               for R of Roots loop
                  if T.Nodes (R).Kind /= Multipart_Entity
                    and then T.Nodes (R).Has_Cid
                    and then Cid_Store.To_String (T.Nodes (R).Cid)
                             = Start_Content_Id
                  then
                     Found := True;
                  end if;
               end loop;
               if not Found then
                  return (Ok => False,
                          The_Error =>
                            Invalid ("smtplib.mime.start-not-found"));
               end if;
            end;
         end if;

         --  Append the multipart node last, pointing at the shifted child roots.
         Root.Media := Media;
         Root.Disp  := No_Disposition;
         Root.Kids  := Children'Length;
         for I in 1 .. Children'Length loop
            Root.Children (I) := Roots (I);
         end loop;
         Root.Has_Preamble := Preamble /= "";
         if Root.Has_Preamble then
            Root.Preamble := Text_Store.Of_String (Preamble);
         end if;
         Root.Has_Epilogue := Epilogue /= "";
         if Root.Has_Epilogue then
            Root.Epilogue := Text_Store.Of_String (Epilogue);
         end if;
         Root.Has_Start := Start_Content_Id /= "";
         if Root.Has_Start then
            Root.Start := Cid_Store.Of_String (Start_Content_Id);
         end if;

         Pos := Pos + 1;
         T.Nodes (Pos)  := Root;
         T.Count        := Pos;
         T.Root         := Pos;
         T.Tree_Depth   := 1 + Max_Child_D;
         T.Attachments  := Attach;
         return (Ok => True, The_Value => T);
      end;
   end Make_Multipart;

   ---------------------------------------------------------------------------
   --  Reading a tree back
   ---------------------------------------------------------------------------

   function Node_Count (Tree : Mime_Tree) return Natural is (Tree.Count);
   function Root (Tree : Mime_Tree) return Node_Reference is (Tree.Root);
   function Depth (Tree : Mime_Tree) return Natural is (Tree.Tree_Depth);
   function Attachment_Count (Tree : Mime_Tree) return Natural is
     (Tree.Attachments);

   function Kind (Tree : Mime_Tree; Node : Node_Reference) return Entity_Kind is
     (Tree.Nodes (Node).Kind);

   function Media (Tree : Mime_Tree; Node : Node_Reference) return Media_Type is
     (Tree.Nodes (Node).Media);

   function Disposition
     (Tree : Mime_Tree; Node : Node_Reference) return Content_Disposition is
     (Tree.Nodes (Node).Disp);

   function Encoding
     (Tree : Mime_Tree; Node : Node_Reference) return Content_Transfer_Encoding
   is (Tree.Nodes (Node).Encoding);

   function Has_Content
     (Tree : Mime_Tree; Node : Node_Reference) return Boolean is
     (Tree.Nodes (Node).Kind /= Multipart_Entity);

   function Content_Of
     (Tree : Mime_Tree; Node : Node_Reference) return Content_Reference is
     (Tree.Nodes (Node).Content);

   function Has_Content_Id
     (Tree : Mime_Tree; Node : Node_Reference) return Boolean is
     (Tree.Nodes (Node).Kind /= Multipart_Entity
      and then Tree.Nodes (Node).Has_Cid);

   function Content_Id (Tree : Mime_Tree; Node : Node_Reference) return String is
     (Cid_Store.To_String (Tree.Nodes (Node).Cid));

   function Child_Count (Tree : Mime_Tree; Node : Node_Reference) return Natural
   is (if Tree.Nodes (Node).Kind = Multipart_Entity
       then Tree.Nodes (Node).Kids else 0);

   function Child
     (Tree : Mime_Tree; Node : Node_Reference; Index : Positive)
      return Node_Reference is
     (Tree.Nodes (Node).Children (Index));

   function Preferred_Alternative
     (Tree : Mime_Tree; Node : Node_Reference) return Node_Reference is
     (Child (Tree, Node, Child_Count (Tree, Node)));

   function Related_Root
     (Tree : Mime_Tree; Node : Node_Reference) return Node_Reference
   is
   begin
      if Tree.Nodes (Node).Has_Start then
         declare
            Target : constant String :=
              Cid_Store.To_String (Tree.Nodes (Node).Start);
         begin
            for I in 1 .. Child_Count (Tree, Node) loop
               declare
                  C : constant Node_Reference := Child (Tree, Node, I);
               begin
                  if Has_Content_Id (Tree, C)
                    and then Content_Id (Tree, C) = Target
                  then
                     return C;
                  end if;
               end;
            end loop;
         end;
      end if;
      return Child (Tree, Node, 1);
   end Related_Root;

   function Preamble (Tree : Mime_Tree; Node : Node_Reference) return String is
     (if Tree.Nodes (Node).Kind = Multipart_Entity
        and then Tree.Nodes (Node).Has_Preamble
      then Text_Store.To_String (Tree.Nodes (Node).Preamble) else "");

   function Epilogue (Tree : Mime_Tree; Node : Node_Reference) return String is
     (if Tree.Nodes (Node).Kind = Multipart_Entity
        and then Tree.Nodes (Node).Has_Epilogue
      then Text_Store.To_String (Tree.Nodes (Node).Epilogue) else "");

   ---------------------------------------------------------------------------
   --  Transport requirements
   ---------------------------------------------------------------------------

   --  The transport class a single node's own body imposes.
   function Node_Transport (N : Node_Record) return Transport_Class is
     (if N.Kind = Multipart_Entity then Seven_Bit
      else Encoding_Transport (N.Encoding));

   function Transport_Requirement (Tree : Mime_Tree) return Transport_Class is
      Result : Transport_Class := Seven_Bit;
   begin
      for I in 1 .. Tree.Count loop
         Result := Transport_Class'Max (Result, Node_Transport (Tree.Nodes (I)));
      end loop;
      return Result;
   end Transport_Requirement;

   function Transport_Requirement
     (Tree : Mime_Tree; Node : Node_Reference) return Transport_Class
   is
      Result : Transport_Class := Node_Transport (Tree.Nodes (Node));
   begin
      if Tree.Nodes (Node).Kind = Multipart_Entity then
         for I in 1 .. Tree.Nodes (Node).Kids loop
            Result :=
              Transport_Class'Max
                (Result,
                 Transport_Requirement (Tree, Tree.Nodes (Node).Children (I)));
         end loop;
      end if;
      return Result;
   end Transport_Requirement;

   function Requires_Smtputf8 (Tree : Mime_Tree) return Boolean is
   begin
      for I in 1 .. Tree.Count loop
         declare
            N : Node_Record renames Tree.Nodes (I);
         begin
            for P in 1 .. N.Media.Count loop
               if N.Media.Params (P).Non_Ascii then
                  return True;
               end if;
            end loop;
            if N.Disp.Present and then N.Disp.Has_Filename
              and then Has_Non_Ascii (Filename_Store.To_String (N.Disp.Filename))
            then
               return True;
            end if;
         end;
      end loop;
      return False;
   end Requires_Smtputf8;

end Smtplib.Mime;

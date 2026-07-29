with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Errors;
with Smtplib.Headers;
with Smtplib.Message_Sources;
with Smtplib.Message_Sources.Memory;
with Smtplib.Message_Sources.Serialized;
with Smtplib.Mime;

with Protocol_Support;

package body Mime_Tests is

   use Smtplib;
   package MS renames Smtplib.Message_Sources;
   package Mem renames Smtplib.Message_Sources.Memory;
   package Ser renames Smtplib.Message_Sources.Serialized;
   package MIME renames Smtplib.Mime;
   package PS renames Protocol_Support;

   use type MIME.Transport_Class;
   use type MIME.Content_Transfer_Encoding;
   use type MIME.Entity_Kind;
   use type MIME.Multipart_Subtype;
   use type MIME.Disposition_Kind;
   use type MIME.Content_Reference;
   use type Ser.Validation_Outcome;

   --  Two content buffers reused by many tests. Aliased and constant so a source
   --  can reference them, and they outlive every tree built from them.
   Plain_Bytes : aliased constant Octet_Array := PS.Bytes ("plain body text");
   Html_Bytes  : aliased constant Octet_Array :=
     PS.Bytes ("<p>html body</p>");

   ---------------------------------------------------------------------------
   --  Small helpers
   ---------------------------------------------------------------------------

   --  Assert a build succeeded and return the tree.
   function Ok (R : MIME.Build_Result; Why : String) return MIME.Mime_Tree is
   begin
      Assert (MIME.Is_Success (R), Why & " (unexpected failure: "
              & (if MIME.Is_Success (R) then ""
                 else Smtplib.Errors.Message_Key (MIME.Error (R))) & ")");
      return MIME.Value (R);
   end Ok;

   --  A discrete text/plain leaf over Plain_Bytes.
   function Plain_Leaf
     (Src      : not null MIME.Content_Reference;
      Encoding : MIME.Content_Transfer_Encoding := MIME.CTE_7bit)
      return MIME.Mime_Tree
   is (Ok (MIME.Make_Discrete (MIME.Text_Plain, Encoding, Src),
           "plain leaf"));

   ---------------------------------------------------------------------------
   --  MIME-TEXT-001: text/plain and text/html leaves.
   ---------------------------------------------------------------------------

   procedure Test_Text_Leaves (T : in out Fixture) is
      pragma Unreferenced (T);
      PSrc : aliased Mem.Memory_Source (Plain_Bytes'Access);
      HSrc : aliased Mem.Memory_Source (Html_Bytes'Access);

      TP : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit,
                                PSrc'Unchecked_Access), "text/plain");
      TH : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Discrete (MIME.Text_Html, MIME.CTE_Quoted_Printable,
                                HSrc'Unchecked_Access), "text/html");
   begin
      Assert (MIME.Node_Count (TP) = 1, "text/plain is one node");
      Assert (MIME.Kind (TP, MIME.Root (TP)) = MIME.Discrete_Entity,
              "text/plain is discrete");
      Assert (MIME.Main_Type (MIME.Media (TP, 1)) = "text"
              and then MIME.Sub_Type (MIME.Media (TP, 1)) = "plain",
              "media is text/plain");
      Assert (MIME.Has_Parameter (MIME.Media (TP, 1), "charset"),
              "text/plain has a charset parameter");
      Assert (MIME.Has_Content (TP, 1)
              and then MIME.Content_Of (TP, 1) = PSrc'Unchecked_Access,
              "leaf references its content source");
      Assert (MIME.Is_Text (MIME.Media (TH, 1))
              and then MIME.Sub_Type (MIME.Media (TH, 1)) = "html",
              "media is text/html");
      Assert (MIME.Transport_Requirement (TP) = MIME.Seven_Bit,
              "7bit text is seven-bit transport");
   end Test_Text_Leaves;

   ---------------------------------------------------------------------------
   --  MIME-ALT-001: multipart/alternative -- child order + least->most rich.
   ---------------------------------------------------------------------------

   procedure Test_Alternative (T : in out Fixture) is
      pragma Unreferenced (T);
      PSrc : aliased Mem.Memory_Source (Plain_Bytes'Access);
      HSrc : aliased Mem.Memory_Source (Html_Bytes'Access);

      --  least rich (plain) first, most rich (html) last -- the contract.
      Plain : constant MIME.Mime_Tree := Plain_Leaf (PSrc'Unchecked_Access);
      Html  : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Discrete (MIME.Text_Html, MIME.CTE_7bit,
                                HSrc'Unchecked_Access), "html leaf");

      Alt : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Multipart (MIME.Multipart_Alternative, [Plain, Html]),
            "alternative");
      R : constant MIME.Node_Reference := MIME.Root (Alt);
   begin
      Assert (MIME.Kind (Alt, R) = MIME.Multipart_Entity, "root is multipart");
      Assert (MIME.Multipart_Kind (MIME.Media (Alt, R)) = MIME.Alternative,
              "subtype is alternative");
      Assert (MIME.Child_Count (Alt, R) = 2, "two children");
      --  MIME-002: child order preserved (least rich first).
      Assert (MIME.Sub_Type (MIME.Media (Alt, MIME.Child (Alt, R, 1))) = "plain",
              "first child is the least-rich text/plain");
      Assert (MIME.Sub_Type (MIME.Media (Alt, MIME.Child (Alt, R, 2))) = "html",
              "last child is the most-rich text/html");
      --  The most-preferred representation is the last child.
      Assert (MIME.Preferred_Alternative (Alt, R) = MIME.Child (Alt, R, 2),
              "preferred alternative is the last (most rich) child");

      --  alternative with a single child is rejected.
      declare
         Bad : constant MIME.Build_Result :=
           MIME.Make_Multipart (MIME.Multipart_Alternative, [Plain]);
      begin
         Assert (not MIME.Is_Success (Bad)
                 and then Smtplib.Errors.Message_Key (MIME.Error (Bad))
                          = "smtplib.mime.alternative-needs-two",
                 "single-child alternative is rejected");
      end;
   end Test_Alternative;

   ---------------------------------------------------------------------------
   --  MIME-MIXED-001: multipart/mixed with a source-referenced attachment.
   ---------------------------------------------------------------------------

   procedure Test_Mixed_Attachment (T : in out Fixture) is
      pragma Unreferenced (T);
      Att_Bytes : aliased constant Octet_Array := PS.Bytes ("PDFDATA....");
      PSrc : aliased Mem.Memory_Source (Plain_Bytes'Access);
      ASrc : aliased Mem.Memory_Source (Att_Bytes'Access);

      Created : constant Smtplib.Headers.Header_Date :=
        Smtplib.Headers.Value
          (Smtplib.Headers.Make_Date
             (2026, Smtplib.Headers.January, 2, Hour => 12, Minute => 0));

      Disp : constant MIME.Disposition_Result :=
        MIME.Make_Disposition
          (Kind => MIME.Attachment, Filename => "report.pdf",
           Has_Size => True, Size => 11,
           Has_Creation => True, Creation => Created);

      Body_Leaf : constant MIME.Mime_Tree := Plain_Leaf (PSrc'Unchecked_Access);
      Att_Leaf  : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Discrete
              (MIME.Application_Octet_Stream, MIME.CTE_Base64,
               ASrc'Unchecked_Access,
               Disposition => MIME.Value (Disp)), "attachment leaf");

      Mixed : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Multipart (MIME.Multipart_Mixed, [Body_Leaf, Att_Leaf]),
            "mixed");
      R  : constant MIME.Node_Reference := MIME.Root (Mixed);
      AN : constant MIME.Node_Reference := MIME.Child (Mixed, R, 2);
   begin
      Assert (MIME.Is_Success (Disp), "attachment disposition is valid");
      Assert (MIME.Node_Count (Mixed) = 3, "mixed has three nodes");
      Assert (MIME.Attachment_Count (Mixed) = 1, "one attachment");
      Assert (MIME.Kind (Mixed, AN) = MIME.Discrete_Entity, "attachment leaf");
      Assert (MIME.Is_Present (MIME.Disposition (Mixed, AN))
              and then MIME.Kind (MIME.Disposition (Mixed, AN)) = MIME.Attachment,
              "attachment disposition present");
      Assert (MIME.Filename (MIME.Disposition (Mixed, AN)) = "report.pdf",
              "presentation filename preserved");
      Assert (MIME.Has_Creation_Date (MIME.Disposition (Mixed, AN)),
              "creation date recorded");
      --  the attachment bytes are referenced, not inlined.
      Assert (MIME.Content_Of (Mixed, AN) = ASrc'Unchecked_Access,
              "attachment content is source-referenced");
   end Test_Mixed_Attachment;

   ---------------------------------------------------------------------------
   --  MIME-RELATED-001: multipart/related root + inline resource (Content-ID).
   ---------------------------------------------------------------------------

   procedure Test_Related (T : in out Fixture) is
      pragma Unreferenced (T);
      Img_Bytes : aliased constant Octet_Array := PS.Bytes ("GIF89a....");
      HSrc : aliased Mem.Memory_Source (Html_Bytes'Access);
      ISrc : aliased Mem.Memory_Source (Img_Bytes'Access);

      Inline_Disp : constant MIME.Content_Disposition :=
        MIME.Value (MIME.Make_Disposition (MIME.Inline));

      Root_Part : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Discrete
              (MIME.Text_Html, MIME.CTE_7bit, HSrc'Unchecked_Access,
               Content_Id => "root@x"), "related root part");
      Image : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Discrete
              (MIME.Value (MIME.Make_Media_Type ("image", "gif")),
               MIME.CTE_Base64, ISrc'Unchecked_Access,
               Disposition => Inline_Disp,
               Content_Id  => "img1@x"), "related image");

      Related : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Multipart
              (MIME.Multipart_Related, [Root_Part, Image],
               Start_Content_Id => "root@x"), "related");
      R : constant MIME.Node_Reference := MIME.Root (Related);
   begin
      Assert (MIME.Multipart_Kind (MIME.Media (Related, R)) = MIME.Related,
              "subtype is related");
      Assert (MIME.Related_Root (Related, R) = MIME.Child (Related, R, 1),
              "start selects the root part by Content-ID");
      Assert (MIME.Has_Content_Id (Related, MIME.Child (Related, R, 2))
              and then MIME.Content_Id (Related, MIME.Child (Related, R, 2))
                       = "img1@x",
              "inline resource carries its Content-ID");

      --  a start that names no child is rejected.
      declare
         Bad : constant MIME.Build_Result :=
           MIME.Make_Multipart
             (MIME.Multipart_Related, [Root_Part, Image],
              Start_Content_Id => "missing@x");
      begin
         Assert (not MIME.Is_Success (Bad)
                 and then Smtplib.Errors.Message_Key (MIME.Error (Bad))
                          = "smtplib.mime.start-not-found",
                 "unknown related start is rejected");
      end;
   end Test_Related;

   ---------------------------------------------------------------------------
   --  MIME-EMPTY-001: an empty part (leaf over an empty source).
   ---------------------------------------------------------------------------

   procedure Test_Empty_Part (T : in out Fixture) is
      pragma Unreferenced (T);
      ESrc : aliased Mem.Empty_Source := Mem.Make_Empty;
      Leaf : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit,
                                ESrc'Unchecked_Access), "empty part");
   begin
      Assert (MIME.Node_Count (Leaf) = 1, "empty part is one node");
      Assert (MIME.Has_Content (Leaf, 1), "empty part still references a source");
      Assert (MIME.Depth (Leaf) = 1, "leaf depth is one");
   end Test_Empty_Part;

   ---------------------------------------------------------------------------
   --  MIME-FILE-001: filename is presentation only, never a filesystem path.
   ---------------------------------------------------------------------------

   procedure Test_Filename_Policy (T : in out Fixture) is
      pragma Unreferenced (T);
      --  A Unicode display filename (UTF-8 "rapport-eté.pdf") with no separator.
      Unicode : constant String :=
        "rapport-et" & Character'Val (16#C3#) & Character'Val (16#A9#) & ".pdf";
      Good : constant MIME.Disposition_Result :=
        MIME.Make_Disposition (MIME.Attachment, Filename => Unicode);
      With_Slash : constant MIME.Disposition_Result :=
        MIME.Make_Disposition (MIME.Attachment, Filename => "/etc/passwd");
      With_Back : constant MIME.Disposition_Result :=
        MIME.Make_Disposition (MIME.Attachment, Filename => "a\b.txt");
   begin
      Assert (MIME.Is_Success (Good), "Unicode presentation filename accepted");
      Assert (MIME.Filename (MIME.Value (Good)) = Unicode,
              "filename stored as an opaque display string");
      Assert (not MIME.Is_Success (With_Slash)
              and then Smtplib.Errors.Message_Key (MIME.Error (With_Slash))
                       = "smtplib.mime.filename-is-path",
              "a '/' path separator is rejected");
      Assert (not MIME.Is_Success (With_Back),
              "a '\\' path separator is rejected");
   end Test_Filename_Policy;

   ---------------------------------------------------------------------------
   --  MIME-PARAM-001: long parameter -- extended-encoding / continuation policy.
   ---------------------------------------------------------------------------

   procedure Test_Parameter_Policy (T : in out Fixture) is
      pragma Unreferenced (T);
      Long : constant String (1 .. 140) := [others => 'x'];
      Long_P : constant MIME.Parameter_Result :=
        MIME.Make_Parameter ("title", Long);

      --  a non-ASCII value needs the RFC 2231 extended encoding.
      Utf8_Val : constant String :=
        "caf" & Character'Val (16#C3#) & Character'Val (16#A9#);
      Utf8_P : constant MIME.Parameter_Result :=
        MIME.Make_Parameter ("label", Utf8_Val, Language => "fr");

      Ascii_P : constant MIME.Parameter_Result :=
        MIME.Make_Parameter ("charset", "utf-8");
   begin
      Assert (MIME.Is_Success (Long_P), "long parameter is valid");
      Assert (MIME.Needs_Continuation (MIME.Value (Long_P)),
              "a long value plans RFC 2231 continuation");
      Assert (MIME.Continuation_Segments (MIME.Value (Long_P)) > 1,
              "continuation plans more than one segment");

      Assert (MIME.Is_Success (Utf8_P), "utf-8 parameter is valid");
      Assert (MIME.Is_Non_Ascii (MIME.Value (Utf8_P)), "value is non-ASCII");
      Assert (MIME.Needs_Extended_Encoding (MIME.Value (Utf8_P)),
              "non-ASCII value + language needs extended encoding");
      Assert (MIME.Has_Language (MIME.Value (Utf8_P))
              and then MIME.Language (MIME.Value (Utf8_P)) = "fr",
              "language tag recorded");

      Assert (MIME.Is_Success (Ascii_P)
              and then not MIME.Needs_Continuation (MIME.Value (Ascii_P))
              and then not MIME.Needs_Extended_Encoding (MIME.Value (Ascii_P)),
              "a short ASCII parameter needs neither");

      --  invalid parameter name (a tspecial) is rejected.
      Assert (not MIME.Is_Success (MIME.Make_Parameter ("a=b", "v")),
              "a tspecial in the name is rejected");
   end Test_Parameter_Policy;

   ---------------------------------------------------------------------------
   --  MIME-ENCAP-001: message/rfc822 encapsulation of a nested serialized source.
   ---------------------------------------------------------------------------

   procedure Test_Encapsulation (T : in out Fixture) is
      pragma Unreferenced (T);
      CRLF : constant String := ASCII.CR & ASCII.LF;
      Raw  : aliased constant Octet_Array :=
        PS.Bytes ("Subject: Inner" & CRLF & CRLF & "inner body" & CRLF);
      Inner : aliased Mem.Memory_Source (Raw'Access);
      Msg   : aliased Ser.Serialized_Message (Inner'Access);
      Ctx   : MS.Operation_Context;
      Built : Ser.Validation_Outcome;
      PSrc  : aliased Mem.Memory_Source (Plain_Bytes'Access);
   begin
      Ser.Build (Msg, Ser.Trust_Unsafe, Ctx, Result => Built);
      Assert (Built = Ser.Accepted, "nested serialized message built");
      declare
         Nested : aliased Ser.Nested_Source (Msg'Access);
         Encap  : constant MIME.Mime_Tree :=
           Ok (MIME.Make_Encapsulated
                 (MIME.Message_Rfc822, MIME.CTE_7bit,
                  Nested'Unchecked_Access), "message/rfc822");
      begin
         Assert (MIME.Kind (Encap, MIME.Root (Encap)) = MIME.Encapsulated_Entity,
                 "entity is encapsulated");
         Assert (MIME.Is_Message (MIME.Media (Encap, 1)), "media is message/*");
         Assert (MIME.Has_Content (Encap, 1), "encapsulated references a source");
      end;

      --  a non-message media type is rejected for encapsulation.
      declare
         Bad : constant MIME.Build_Result :=
           MIME.Make_Encapsulated
             (MIME.Text_Plain, MIME.CTE_7bit, PSrc'Unchecked_Access);
      begin
         Assert (not MIME.Is_Success (Bad)
                 and then Smtplib.Errors.Message_Key (MIME.Error (Bad))
                          = "smtplib.mime.not-message-type",
                 "encapsulating a non-message type is rejected");
      end;
   end Test_Encapsulation;

   ---------------------------------------------------------------------------
   --  MIME-XPORT-001: transfer-encoding -> transport-requirement mapping.
   ---------------------------------------------------------------------------

   procedure Test_Transport_Mapping (T : in out Fixture) is
      pragma Unreferenced (T);
      B8 : aliased Mem.Memory_Source (Plain_Bytes'Access);
      BB : aliased Mem.Memory_Source (Html_Bytes'Access);
   begin
      --  the pure encoding -> class mapping.
      Assert (MIME.Encoding_Transport (MIME.CTE_7bit) = MIME.Seven_Bit,
              "7bit -> seven-bit");
      Assert (MIME.Encoding_Transport (MIME.CTE_Quoted_Printable)
              = MIME.Seven_Bit, "quoted-printable -> seven-bit");
      Assert (MIME.Encoding_Transport (MIME.CTE_Base64) = MIME.Seven_Bit,
              "base64 -> seven-bit");
      Assert (MIME.Encoding_Transport (MIME.CTE_8bit) = MIME.Eight_Bit,
              "8bit -> eight-bit");
      Assert (MIME.Encoding_Transport (MIME.CTE_Binary) = MIME.Binary,
              "binary -> binary");

      --  a binary part imposes Binary => BINARYMIME + CHUNKING + BDAT (TXN-005).
      declare
         Bin : constant MIME.Mime_Tree :=
           Ok (MIME.Make_Discrete (MIME.Application_Octet_Stream,
                                   MIME.CTE_Binary, BB'Unchecked_Access),
               "binary leaf");
      begin
         Assert (MIME.Transport_Requirement (Bin) = MIME.Binary,
                 "binary leaf requires binary transport");
         Assert (MIME.Requires_Binarymime (Bin), "requires BINARYMIME");
         Assert (MIME.Requires_Chunking (Bin), "requires CHUNKING (TXN-005)");
         Assert (MIME.Requires_Bdat (Bin), "requires BDAT (TXN-005)");
         Assert (not MIME.Requires_8bitmime (Bin),
                 "binary is not merely 8BITMIME");
      end;

      --  the tree requirement is the MAX over parts: 8bit + binary => Binary.
      declare
         Eight : constant MIME.Mime_Tree :=
           Ok (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_8bit,
                                   B8'Unchecked_Access), "8bit leaf");
         Bin2  : constant MIME.Mime_Tree :=
           Ok (MIME.Make_Discrete (MIME.Application_Octet_Stream,
                                   MIME.CTE_Binary, BB'Unchecked_Access),
               "binary leaf 2");
         Mixed : constant MIME.Mime_Tree :=
           Ok (MIME.Make_Multipart (MIME.Multipart_Mixed, [Eight, Bin2]),
               "8bit+binary mixed");
      begin
         Assert (MIME.Transport_Requirement (Eight) = MIME.Eight_Bit,
                 "8bit leaf requires eight-bit");
         Assert (MIME.Transport_Requirement (Mixed) = MIME.Binary,
                 "tree requirement is the max over parts");
         --  the sub-tree at the 8bit child is only eight-bit.
         Assert (MIME.Transport_Requirement
                   (Mixed, MIME.Child (Mixed, MIME.Root (Mixed), 1))
                 = MIME.Eight_Bit, "per-node requirement is local");
      end;
   end Test_Transport_Mapping;

   ---------------------------------------------------------------------------
   --  MIME-LIMIT-001: depth / parts / children / attachment rejections.
   ---------------------------------------------------------------------------

   procedure Test_Limits (T : in out Fixture) is
      pragma Unreferenced (T);
      A : aliased Mem.Memory_Source (Plain_Bytes'Access);
      B : aliased Mem.Memory_Source (Html_Bytes'Access);

      L1 : constant MIME.Mime_Tree := Plain_Leaf (A'Unchecked_Access);
      L2 : constant MIME.Mime_Tree := Plain_Leaf (B'Unchecked_Access);

      function Att_Leaf (Src : not null MIME.Content_Reference)
                         return MIME.Mime_Tree is
        (Ok (MIME.Make_Discrete
               (MIME.Application_Octet_Stream, MIME.CTE_Base64, Src,
                Disposition =>
                  MIME.Value (MIME.Make_Disposition (MIME.Attachment))),
             "attachment"));
   begin
      --  children limit (checked before parts).
      declare
         Lim : constant MIME.Mime_Limits :=
           (Max_Depth => 8, Max_Parts => 100, Max_Children => 1,
            Max_Attachments => 20, Max_Parameters => 16);
         R : constant MIME.Build_Result :=
           MIME.Make_Multipart (MIME.Multipart_Mixed, [L1, L2], Limits => Lim);
      begin
         Assert (not MIME.Is_Success (R)
                 and then Smtplib.Errors.Message_Key (MIME.Error (R))
                          = "smtplib.mime.too-many-children",
                 "too-many-children rejected");
      end;

      --  parts limit.
      declare
         Lim : constant MIME.Mime_Limits :=
           (Max_Depth => 8, Max_Parts => 2, Max_Children => 100,
            Max_Attachments => 20, Max_Parameters => 16);
         R : constant MIME.Build_Result :=
           MIME.Make_Multipart (MIME.Multipart_Mixed, [L1, L2], Limits => Lim);
      begin
         Assert (not MIME.Is_Success (R)
                 and then Smtplib.Errors.Message_Key (MIME.Error (R))
                          = "smtplib.mime.too-many-parts",
                 "too-many-parts rejected");
      end;

      --  depth limit: leaf(1) -> mixed(2) -> mixed(3) exceeds Max_Depth 2.
      declare
         Lim : constant MIME.Mime_Limits :=
           (Max_Depth => 2, Max_Parts => 100, Max_Children => 100,
            Max_Attachments => 20, Max_Parameters => 16);
         Inner : constant MIME.Mime_Tree :=
           Ok (MIME.Make_Multipart (MIME.Multipart_Mixed, [L1], Limits => Lim),
               "inner mixed (depth 2)");
         R : constant MIME.Build_Result :=
           MIME.Make_Multipart (MIME.Multipart_Mixed, [Inner], Limits => Lim);
      begin
         Assert (not MIME.Is_Success (R)
                 and then Smtplib.Errors.Message_Key (MIME.Error (R))
                          = "smtplib.mime.depth-exceeded",
                 "depth-exceeded rejected");
      end;

      --  attachment limit.
      declare
         Lim : constant MIME.Mime_Limits :=
           (Max_Depth => 8, Max_Parts => 100, Max_Children => 100,
            Max_Attachments => 1, Max_Parameters => 16);
         R : constant MIME.Build_Result :=
           MIME.Make_Multipart
             (MIME.Multipart_Mixed,
              [Att_Leaf (A'Unchecked_Access), Att_Leaf (B'Unchecked_Access)],
              Limits => Lim);
      begin
         Assert (not MIME.Is_Success (R)
                 and then Smtplib.Errors.Message_Key (MIME.Error (R))
                          = "smtplib.mime.too-many-attachments",
                 "too-many-attachments rejected");
      end;
   end Test_Limits;

   ---------------------------------------------------------------------------
   --  MIME-DET-001: deterministic structure -- build twice, identical trees.
   ---------------------------------------------------------------------------

   function Same_Structure (X, Y : MIME.Mime_Tree) return Boolean is
   begin
      if MIME.Node_Count (X) /= MIME.Node_Count (Y)
        or else MIME.Root (X) /= MIME.Root (Y)
        or else MIME.Depth (X) /= MIME.Depth (Y)
      then
         return False;
      end if;
      for N in 1 .. MIME.Node_Count (X) loop
         if MIME.Kind (X, N) /= MIME.Kind (Y, N)
           or else MIME.Main_Type (MIME.Media (X, N))
                   /= MIME.Main_Type (MIME.Media (Y, N))
           or else MIME.Sub_Type (MIME.Media (X, N))
                   /= MIME.Sub_Type (MIME.Media (Y, N))
           or else MIME.Child_Count (X, N) /= MIME.Child_Count (Y, N)
         then
            return False;
         end if;
         for I in 1 .. MIME.Child_Count (X, N) loop
            if MIME.Child (X, N, I) /= MIME.Child (Y, N, I) then
               return False;
            end if;
         end loop;
      end loop;
      return True;
   end Same_Structure;

   procedure Test_Determinism (T : in out Fixture) is
      pragma Unreferenced (T);
      A : aliased Mem.Memory_Source (Plain_Bytes'Access);
      B : aliased Mem.Memory_Source (Html_Bytes'Access);

      function Build return MIME.Mime_Tree is
         P : constant MIME.Mime_Tree := Plain_Leaf (A'Unchecked_Access);
         H : constant MIME.Mime_Tree :=
           Ok (MIME.Make_Discrete (MIME.Text_Html, MIME.CTE_7bit,
                                   B'Unchecked_Access), "html");
      begin
         return Ok (MIME.Make_Multipart
                      (MIME.Multipart_Alternative, [P, H]), "alt");
      end Build;

      One : constant MIME.Mime_Tree := Build;
      Two : constant MIME.Mime_Tree := Build;
   begin
      Assert (Same_Structure (One, Two),
              "MIME-002: building twice yields identical structure + order");
   end Test_Determinism;

   ---------------------------------------------------------------------------
   --  MIME-UTF8-001: SMTPUTF8-required detection (non-ASCII parameters).
   ---------------------------------------------------------------------------

   procedure Test_Smtputf8 (T : in out Fixture) is
      pragma Unreferenced (T);
      A : aliased Mem.Memory_Source (Plain_Bytes'Access);
      B : aliased Mem.Memory_Source (Html_Bytes'Access);

      Utf8_Name : constant String :=
        "na" & Character'Val (16#C3#) & Character'Val (16#AF#) & "ve";  --  naïve

      Media_Utf8 : constant MIME.Media_Type :=
        MIME.With_Parameter
          (MIME.Application_Octet_Stream,
           MIME.Value (MIME.Make_Parameter ("name", Utf8_Name)));

      Ascii_Tree : constant MIME.Mime_Tree := Plain_Leaf (A'Unchecked_Access);
      Utf8_Tree  : constant MIME.Mime_Tree :=
        Ok (MIME.Make_Discrete (Media_Utf8, MIME.CTE_Base64,
                                B'Unchecked_Access), "utf-8 param leaf");
   begin
      Assert (not MIME.Requires_Smtputf8 (Ascii_Tree),
              "an all-ASCII tree does not require SMTPUTF8");
      Assert (MIME.Requires_Smtputf8 (Utf8_Tree),
              "a non-ASCII parameter requires SMTPUTF8");
   end Test_Smtputf8;

   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test (Caller.Create
        ("MIME-TEXT-001: text/plain and text/html leaves", Test_Text_Leaves'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-ALT-001: multipart/alternative child order + least->most rich",
         Test_Alternative'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-MIXED-001: multipart/mixed with a source-referenced attachment",
         Test_Mixed_Attachment'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-RELATED-001: multipart/related root + inline resource (Content-ID)",
         Test_Related'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-EMPTY-001: an empty part", Test_Empty_Part'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-FILE-001: filename is presentation only, path separators rejected",
         Test_Filename_Policy'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-PARAM-001: long parameter extended-encoding/continuation policy",
         Test_Parameter_Policy'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-ENCAP-001: message/rfc822 encapsulation of a nested source",
         Test_Encapsulation'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-XPORT-001: transfer-encoding to transport-requirement mapping",
         Test_Transport_Mapping'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-LIMIT-001: depth/parts/children/attachment limit rejections",
         Test_Limits'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-DET-001: deterministic structure and child order",
         Test_Determinism'Access));
      Suite.Add_Test (Caller.Create
        ("MIME-UTF8-001: SMTPUTF8-required detection", Test_Smtputf8'Access));
   end Add_Tests;

end Mime_Tests;

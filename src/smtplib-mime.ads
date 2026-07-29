--  Smtplib.Mime -- the immutable bounded MIME entity tree (section 19).
--
--  This layer PLANS and REPORTS the structure of a MIME message. It knows about
--  media types, parameters, dispositions, content-transfer encodings, and the
--  entity tree; it knows NOTHING about live SMTP sessions, transactions, the
--  network, TLS, or negotiated capabilities. It never opens a connection and
--  never reads content -- it only records what a later phase must do.
--
--  Leaf content is a REFERENCE, never a copy. A discrete or encapsulated entity
--  carries a Content_Reference -- an access to a Message_Sources.Content_Source
--  owned by the caller -- so the tree stays a small metadata value even when the
--  content it plans is many megabytes. The tree holds media types, parameters,
--  and a flat node arena; the octets live behind the source handles.
--
--  The tree is an immutable, bounded, acyclic value (invariant MIME-001). It is
--  a flat node arena: entities are nodes in a fixed-capacity array, and a
--  multipart entity references its children by their one-based node index. A
--  cycle is impossible by construction -- each combining constructor copies its
--  child sub-trees into a fresh arena and can only point a new parent at nodes
--  that already exist, so no node can ever reach itself. Depth, total parts,
--  per-multipart children, and attachments are all bounded and enforced when an
--  entity is built; a request that would exceed a limit fails with a structured
--  error rather than growing (values, not exceptions).
--
--  Multipart child order is the serialization order (invariant MIME-002): the
--  exact order children are passed to Make_Multipart is preserved and never
--  reordered. Building the same tree twice yields an identical structure.
--
--  Boundary delimiters are NOT chosen here. They are assigned deterministically
--  during planning / serialization (a later phase) and fixed at message
--  finalization for retry stability; baking a boundary into the semantic tree
--  would defeat that, so this layer stores none.
--
--  By-value size: the node arena has a fixed compile-time capacity and every
--  string is bounded, so a Mime_Tree is a bounded value on the order of a header
--  set -- tens to low hundreds of kilobytes at the storage ceilings below, never
--  the size of the content it plans. See the private part for the ceilings.
with Smtplib.Errors;
with Smtplib.Headers;
with Smtplib.Limits;
with Smtplib.Message_Sources;
with Smtplib.Text;

package Smtplib.Mime is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Configured limits
   ---------------------------------------------------------------------------

   --  The structural limits this layer enforces when an entity is built. They
   --  default to the conservative profile's MIME caps and can be derived from a
   --  full Resource_Limits profile with Limits_From. Each is additionally
   --  clamped to this package's compile-time storage capacity, so a tree is
   --  bounded by construction whatever the configured limit says.
   type Mime_Limits is record
      Max_Depth       : Positive := 8;
      Max_Parts       : Positive := 100;
      Max_Children    : Positive := 100;
      Max_Attachments : Positive := 20;
      Max_Parameters  : Positive := 16;
   end record;

   --  The default MIME limits (the conservative profile's MIME caps).
   Default_Mime_Limits : constant Mime_Limits :=
     (Max_Depth => 8, Max_Parts => 100, Max_Children => 100,
      Max_Attachments => 20, Max_Parameters => 16);

   --  Derive the MIME limits from a full resource-limits profile.
   --  @param Limits A validated resource-limits profile.
   --  @return The MIME caps taken from Limits.
   function Limits_From
     (Limits : Smtplib.Limits.Resource_Limits) return Mime_Limits;

   ---------------------------------------------------------------------------
   --  Content-transfer encoding and its transport requirement
   ---------------------------------------------------------------------------

   --  A per-entity content-transfer-encoding (RFC 2045).
   type Content_Transfer_Encoding is
     (CTE_7bit,             --  US-ASCII, short lines: 7-bit transport is enough
      CTE_8bit,             --  8-bit octets in short lines: needs 8BITMIME
      CTE_Binary,           --  arbitrary octets, any length: needs BINARYMIME
      CTE_Quoted_Printable, --  =HH escaping: 7-bit-safe on the wire
      CTE_Base64);          --  base64: 7-bit-safe on the wire

   --  The transport class an entity (or a whole tree) imposes on the SMTP path.
   --  A tree's requirement is the maximum over its entities, ordered
   --  Seven_Bit < Eight_Bit < Binary.
   type Transport_Class is (Seven_Bit, Eight_Bit, Binary);

   --  The transport class a single content-transfer-encoding imposes:
   --  7bit / quoted-printable / base64 are 7-bit-safe (Seven_Bit); 8bit needs
   --  8BITMIME (Eight_Bit); binary needs BINARYMIME + CHUNKING + BDAT (Binary).
   --  The mapping is total and deterministic.
   --  @param Encoding The content-transfer-encoding.
   --  @return The transport class it requires.
   function Encoding_Transport
     (Encoding : Content_Transfer_Encoding) return Transport_Class is
     (case Encoding is
         when CTE_7bit | CTE_Quoted_Printable | CTE_Base64 => Seven_Bit,
         when CTE_8bit                                      => Eight_Bit,
         when CTE_Binary                                    => Binary);

   ---------------------------------------------------------------------------
   --  Content parameter (RFC 2045 / RFC 2231)
   ---------------------------------------------------------------------------

   --  A structured media-type or disposition parameter. It preserves the
   --  semantic UTF-8 value, an optional language tag, and an optional ASCII
   --  fallback, and records a deterministic extended-encoding / continuation
   --  policy (RFC 2231) so a later phase can plan the wire form without
   --  re-deciding anything. The name is an RFC 2045 token; the value is free
   --  semantic UTF-8 (no line breaks or NUL).
   type Content_Parameter is private;

   --  The result of validating a parameter: the value, or a structured error.
   type Parameter_Result is private;

   function Is_Success (R : Parameter_Result) return Boolean;
   function Value (R : Parameter_Result) return Content_Parameter
     with Pre => Is_Success (R);
   function Error (R : Parameter_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build a content parameter. Name must be a non-empty RFC 2045 token
   --  (ASCII, no controls, space, or tspecials). Value is semantic UTF-8 and
   --  must carry no CR, LF, NUL, other control, or malformed UTF-8. Language,
   --  when present, is an RFC 5646-style ASCII tag. Ascii_Fallback, when
   --  present, is a pure-ASCII printable rendering used for legacy receivers.
   --  The policy flags (extended encoding, continuation, segment count) are
   --  derived here and fixed.
   --  @param Name The parameter name (ASCII token).
   --  @param Value The semantic value (UTF-8).
   --  @param Language An optional language tag (ASCII); empty means none.
   --  @param Ascii_Fallback An optional ASCII fallback; empty means none.
   --  @return The parameter, or a failure. Message keys:
   --     smtplib.mime.invalid-parameter-name, smtplib.mime.invalid-parameter-value,
   --     smtplib.mime.invalid-parameter-language, smtplib.mime.invalid-parameter-fallback.
   function Make_Parameter
     (Name           : String;
      Value          : String;
      Language       : String := "";
      Ascii_Fallback : String := "") return Parameter_Result;

   --  The parameter name (the stored ASCII token).
   function Parameter_Name (P : Content_Parameter) return String;

   --  The semantic UTF-8 value.
   function Parameter_Value (P : Content_Parameter) return String;

   --  Whether a language tag is present.
   function Has_Language (P : Content_Parameter) return Boolean;

   --  The language tag. Only valid when Has_Language.
   function Language (P : Content_Parameter) return String
     with Pre => Has_Language (P);

   --  Whether an ASCII fallback is present.
   function Has_Fallback (P : Content_Parameter) return Boolean;

   --  The ASCII fallback. Only valid when Has_Fallback.
   function Ascii_Fallback (P : Content_Parameter) return String
     with Pre => Has_Fallback (P);

   --  Whether the semantic value contains any non-ASCII octet.
   function Is_Non_Ascii (P : Content_Parameter) return Boolean;

   --  Whether the wire form needs the RFC 2231 extended encoding
   --  (name*=charset'lang'pct-encoded). True when the value is non-ASCII or a
   --  language tag is present.
   function Needs_Extended_Encoding (P : Content_Parameter) return Boolean;

   --  Whether the wire form needs RFC 2231 continuation (name*0*, name*1*, ...)
   --  because the value is too long for a single parameter line.
   function Needs_Continuation (P : Content_Parameter) return Boolean;

   --  The number of continuation segments the value plans to (at least one).
   --  A deterministic planning count; the exact byte split is a later phase.
   function Continuation_Segments (P : Content_Parameter) return Positive;

   ---------------------------------------------------------------------------
   --  Media type (RFC 2045 type/subtype + parameters)
   ---------------------------------------------------------------------------

   --  A structured media type: an ASCII type/subtype token pair (compared
   --  case-insensitively) and a bounded, deterministic-order parameter list.
   --  Open to registered, vendor, and extension types. Immutable once built.
   type Media_Type is private;

   --  The classification of a multipart subtype token.
   type Multipart_Subtype is
     (Mixed, Alternative, Related, Digest, Parallel, Other_Subtype);

   --  The result of validating a media type: the value, or a structured error.
   type Media_Result is private;

   function Is_Success (R : Media_Result) return Boolean;
   function Value (R : Media_Result) return Media_Type
     with Pre => Is_Success (R);
   function Error (R : Media_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build a media type from a type and subtype token. Both must be non-empty
   --  RFC 2045 tokens (ASCII, no controls, CR, LF, space, or tspecials) within
   --  the token length ceiling.
   --  @param Main_Type The top-level type token (for example "text").
   --  @param Sub_Type The subtype token (for example "plain").
   --  @return The media type, or a failure. Message key
   --     smtplib.mime.invalid-media-type.
   function Make_Media_Type
     (Main_Type : String;
      Sub_Type  : String) return Media_Result;

   --  Return a copy of MT with Parameter appended. Parameter order is preserved
   --  (deterministic serialization order). When the parameter list is at the
   --  effective capacity (the smaller of Limits.Max_Parameters and the storage
   --  ceiling) the parameter is dropped and MT is returned unchanged, so the
   --  media type stays bounded.
   --  @param MT The media type to extend.
   --  @param Parameter The parameter to append.
   --  @param Limits The configured MIME limits (bounds the parameter count).
   --  @return A copy of MT with Parameter appended when there is room.
   function With_Parameter
     (MT        : Media_Type;
      Parameter : Content_Parameter;
      Limits    : Mime_Limits := Default_Mime_Limits) return Media_Type;

   --  The top-level type token (as stored).
   function Main_Type (MT : Media_Type) return String;

   --  The subtype token (as stored).
   function Sub_Type (MT : Media_Type) return String;

   --  Whether the top-level type is "multipart" (case-insensitive).
   function Is_Multipart (MT : Media_Type) return Boolean;

   --  Whether the top-level type is "message" (case-insensitive).
   function Is_Message (MT : Media_Type) return Boolean;

   --  Whether the top-level type is "text" (case-insensitive).
   function Is_Text (MT : Media_Type) return Boolean;

   --  The multipart subtype classification (Other_Subtype when not multipart or
   --  an unrecognized subtype).
   function Multipart_Kind (MT : Media_Type) return Multipart_Subtype;

   --  Whether two media types have the same type and subtype, compared
   --  case-insensitively over ASCII (parameters are ignored).
   function Same_Type (Left, Right : Media_Type) return Boolean;

   --  The number of parameters.
   function Parameter_Count (MT : Media_Type) return Natural;

   --  The parameter at a one-based index (in deterministic order).
   function Parameter (MT : Media_Type; Index : Positive) return Content_Parameter
     with Pre => Index <= Parameter_Count (MT);

   --  Whether any parameter carries a value of Name (case-insensitive token).
   function Has_Parameter (MT : Media_Type; Name : String) return Boolean;

   ---------------------------------------------------------------------------
   --  Built-in convenience media types
   ---------------------------------------------------------------------------

   --  text/plain with a charset parameter (default utf-8).
   function Text_Plain (Charset : String := "utf-8") return Media_Type;

   --  text/html with a charset parameter (default utf-8).
   function Text_Html (Charset : String := "utf-8") return Media_Type;

   --  application/octet-stream.
   function Application_Octet_Stream return Media_Type;

   --  message/rfc822.
   function Message_Rfc822 return Media_Type;

   --  message/global.
   function Message_Global return Media_Type;

   --  multipart/mixed.
   function Multipart_Mixed return Media_Type;

   --  multipart/alternative.
   function Multipart_Alternative return Media_Type;

   --  multipart/related.
   function Multipart_Related return Media_Type;

   --  multipart/digest.
   function Multipart_Digest return Media_Type;

   --  multipart/parallel.
   function Multipart_Parallel return Media_Type;

   ---------------------------------------------------------------------------
   --  Content disposition (RFC 2183)
   ---------------------------------------------------------------------------

   --  How an entity is presented.
   type Disposition_Kind is (Inline, Attachment, Extension_Disposition);

   --  A content disposition. A filename is PRESENTATION metadata only -- never a
   --  filesystem path: path separators are rejected at construction and the
   --  stored value is an opaque display string. The source, not the
   --  disposition, decides what bytes are sent.
   type Content_Disposition is private;

   --  The absence of a disposition.
   No_Disposition : constant Content_Disposition;

   --  A placeholder date. It stands in for a disposition's creation or
   --  modification date when none is present and is never read unless the
   --  matching Has_* flag is set. (Header_Date is private in Smtplib.Headers and
   --  has no public "any date" value, so this layer provides one. It is a
   --  function -- not a constant -- so it is evaluated only when a caller omits
   --  the argument, keeping this package preelaborable.)
   function No_Date return Smtplib.Headers.Header_Date;

   --  The result of validating a disposition: the value, or a structured error.
   type Disposition_Result is private;

   function Is_Success (R : Disposition_Result) return Boolean;
   function Value (R : Disposition_Result) return Content_Disposition
     with Pre => Is_Success (R);
   function Error (R : Disposition_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build a content disposition. Filename, when non-empty, is validated as a
   --  presentation string: it must carry no path separator ('/' or '\'), no
   --  ".." path segment, and no CR, LF, NUL, or other control; it is stored as
   --  an opaque display string. Ext_Token names the disposition when Kind is
   --  Extension_Disposition (an RFC 2045 token). Optional size and
   --  creation/modification dates are recorded as declared metadata.
   --  @param Kind The disposition kind.
   --  @param Filename An optional presentation filename; empty means none.
   --  @param Ext_Token The extension disposition token (only for
   --     Extension_Disposition); empty otherwise.
   --  @param Has_Size Whether a size parameter is present.
   --  @param Size The declared content size (only when Has_Size).
   --  @param Has_Creation Whether a creation-date parameter is present.
   --  @param Creation The creation date (only when Has_Creation).
   --  @param Has_Modification Whether a modification-date parameter is present.
   --  @param Modification The modification date (only when Has_Modification).
   --  @return The disposition, or a failure. Message keys:
   --     smtplib.mime.filename-is-path, smtplib.mime.invalid-filename,
   --     smtplib.mime.invalid-disposition-token.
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
      return Disposition_Result;

   --  Whether a disposition is present at all.
   function Is_Present (D : Content_Disposition) return Boolean;

   --  The disposition kind. Only meaningful when Is_Present.
   function Kind (D : Content_Disposition) return Disposition_Kind
     with Pre => Is_Present (D);

   --  Whether a presentation filename is present.
   function Has_Filename (D : Content_Disposition) return Boolean;

   --  The presentation filename (an opaque display string). Only valid when
   --  Has_Filename.
   function Filename (D : Content_Disposition) return String
     with Pre => Has_Filename (D);

   --  The extension disposition token. Only valid when Kind is
   --  Extension_Disposition.
   function Extension_Token (D : Content_Disposition) return String;

   --  Whether a size parameter is present.
   function Has_Size (D : Content_Disposition) return Boolean;

   --  The declared size. Only valid when Has_Size.
   function Size (D : Content_Disposition) return Content_Size
     with Pre => Has_Size (D);

   --  Whether a creation date is present.
   function Has_Creation_Date (D : Content_Disposition) return Boolean;

   --  The creation date. Only valid when Has_Creation_Date.
   function Creation_Date (D : Content_Disposition) return Smtplib.Headers.Header_Date
     with Pre => Has_Creation_Date (D);

   --  Whether a modification date is present.
   function Has_Modification_Date (D : Content_Disposition) return Boolean;

   --  The modification date. Only valid when Has_Modification_Date.
   function Modification_Date (D : Content_Disposition) return Smtplib.Headers.Header_Date
     with Pre => Has_Modification_Date (D);

   ---------------------------------------------------------------------------
   --  Content reference (a leaf's link to its content source)
   ---------------------------------------------------------------------------

   --  A reference to a caller-owned content source. A discrete or encapsulated
   --  entity carries one instead of the bytes, so the tree stays small. The
   --  tree never opens or reads it -- it hands it to a later phase. Supply it
   --  with 'Unchecked_Access; the caller guarantees the source outlives the
   --  tree.
   type Content_Reference is access all Smtplib.Message_Sources.Content_Source'Class;

   ---------------------------------------------------------------------------
   --  The MIME entity tree
   ---------------------------------------------------------------------------

   --  The shape of a MIME entity.
   type Entity_Kind is
     (Discrete_Entity,      --  a leaf: media type + encoding + content source
      Multipart_Entity,     --  an ordered list of child entities
      Encapsulated_Entity); --  message/rfc822 or message/global wrapping a source

   --  A one-based index into a tree's node arena (0 is "no node").
   subtype Node_Reference is Natural;

   --  An immutable, bounded, acyclic MIME entity tree (invariant MIME-001). A
   --  single leaf is a one-node tree; a multipart or encapsulated entity is
   --  built from sub-trees. Built once and read; every constructor returns a
   --  new tree.
   type Mime_Tree is private;

   --  The result of building a tree: the tree, or a structured error.
   type Build_Result is private;

   function Is_Success (R : Build_Result) return Boolean;
   function Value (R : Build_Result) return Mime_Tree with Pre => Is_Success (R);
   function Error (R : Build_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  An ordered list of child sub-trees, as passed to Make_Multipart. The
   --  order is the serialization order (invariant MIME-002).
   type Tree_Array is array (Positive range <>) of Mime_Tree;

   --  Build a discrete (leaf) entity: a one-node tree referencing Content.
   --  @param Media The media type (any registered/vendor/extension type).
   --  @param Encoding The content-transfer-encoding.
   --  @param Content A reference to the content source (never copied).
   --  @param Disposition The disposition (No_Disposition when none).
   --  @param Content_Id An optional Content-ID (angle-bracket-less); empty means
   --     none. Used by multipart/related to name the referenced part.
   --  @param Limits The configured MIME limits.
   --  @return The one-node tree, or a failure. Message keys:
   --     smtplib.mime.invalid-content-id, smtplib.mime.too-many-parts.
   function Make_Discrete
     (Media       : Media_Type;
      Encoding    : Content_Transfer_Encoding;
      Content     : not null Content_Reference;
      Disposition : Content_Disposition := No_Disposition;
      Content_Id  : String := "";
      Limits      : Mime_Limits := Default_Mime_Limits) return Build_Result;

   --  Build an encapsulated message entity (message/rfc822 or message/global)
   --  wrapping a nested serialized-message source. It is a leaf in THIS tree:
   --  the nested message is opaque octets behind the source, so it contributes
   --  one node and depth one here.
   --  @param Media The media type (must be message/rfc822 or message/global).
   --  @param Encoding The content-transfer-encoding.
   --  @param Nested A reference to the nested serialized-message source.
   --  @param Disposition The disposition (No_Disposition when none).
   --  @param Content_Id An optional Content-ID; empty means none.
   --  @param Limits The configured MIME limits.
   --  @return The one-node tree, or a failure. Message keys:
   --     smtplib.mime.not-message-type, smtplib.mime.invalid-content-id,
   --     smtplib.mime.too-many-parts.
   function Make_Encapsulated
     (Media       : Media_Type;
      Encoding    : Content_Transfer_Encoding;
      Nested      : not null Content_Reference;
      Disposition : Content_Disposition := No_Disposition;
      Content_Id  : String := "";
      Limits      : Mime_Limits := Default_Mime_Limits) return Build_Result;

   --  Build a multipart entity from an ordered list of child sub-trees. Child
   --  order is preserved exactly (invariant MIME-002). The children are copied
   --  into a fresh arena, so the result is acyclic by construction (MIME-001).
   --
   --  Subtype contracts (validated / documented):
   --    * multipart/alternative -- children are ordered LEAST rich to MOST rich;
   --      the LAST child is the most-preferred representation. At least two
   --      children are required.
   --    * multipart/related -- Start_Content_Id, when given, selects the root
   --      part by its Content-ID; it must match some child's Content-ID. The
   --      root media type is named by a `type` parameter on Media.
   --    * multipart/digest -- children default to message/rfc822 (not enforced).
   --  Preamble and Epilogue are optional bounded plain text (no NUL).
   --
   --  @param Media The multipart media type (top-level type must be multipart).
   --  @param Children The ordered child sub-trees (at least one).
   --  @param Preamble Optional preamble text.
   --  @param Epilogue Optional epilogue text.
   --  @param Start_Content_Id Optional related root selector (Content-ID).
   --  @param Limits The configured MIME limits.
   --  @return The multipart tree, or a failure. Message keys:
   --     smtplib.mime.not-multipart, smtplib.mime.no-children,
   --     smtplib.mime.too-many-children, smtplib.mime.too-many-parts,
   --     smtplib.mime.depth-exceeded, smtplib.mime.too-many-attachments,
   --     smtplib.mime.alternative-needs-two, smtplib.mime.start-not-found.
   function Make_Multipart
     (Media            : Media_Type;
      Children         : Tree_Array;
      Preamble         : String := "";
      Epilogue         : String := "";
      Start_Content_Id : String := "";
      Limits           : Mime_Limits := Default_Mime_Limits) return Build_Result;

   ---------------------------------------------------------------------------
   --  Reading a tree back
   ---------------------------------------------------------------------------

   --  The number of entity nodes in the tree.
   function Node_Count (Tree : Mime_Tree) return Natural;

   --  The index of the root entity node (0 for an empty tree).
   function Root (Tree : Mime_Tree) return Node_Reference;

   --  The total depth of the tree (a leaf is depth 1).
   function Depth (Tree : Mime_Tree) return Natural;

   --  The number of entities whose disposition kind is Attachment.
   function Attachment_Count (Tree : Mime_Tree) return Natural;

   --  The kind of the entity at a node.
   function Kind (Tree : Mime_Tree; Node : Node_Reference) return Entity_Kind
     with Pre => Node in 1 .. Node_Count (Tree);

   --  The media type of the entity at a node.
   function Media (Tree : Mime_Tree; Node : Node_Reference) return Media_Type
     with Pre => Node in 1 .. Node_Count (Tree);

   --  The disposition of the entity at a node.
   function Disposition
     (Tree : Mime_Tree; Node : Node_Reference) return Content_Disposition
     with Pre => Node in 1 .. Node_Count (Tree);

   --  The content-transfer-encoding of a discrete or encapsulated entity.
   function Encoding
     (Tree : Mime_Tree; Node : Node_Reference) return Content_Transfer_Encoding
     with Pre => Node in 1 .. Node_Count (Tree)
                 and then Kind (Tree, Node) /= Multipart_Entity;

   --  Whether the entity at a node carries a content reference (discrete or
   --  encapsulated).
   function Has_Content (Tree : Mime_Tree; Node : Node_Reference) return Boolean
     with Pre => Node in 1 .. Node_Count (Tree);

   --  The content reference of a discrete or encapsulated entity.
   function Content_Of
     (Tree : Mime_Tree; Node : Node_Reference) return Content_Reference
     with Pre => Node in 1 .. Node_Count (Tree) and then Has_Content (Tree, Node);

   --  Whether the entity at a node carries a Content-ID.
   function Has_Content_Id (Tree : Mime_Tree; Node : Node_Reference) return Boolean
     with Pre => Node in 1 .. Node_Count (Tree);

   --  The Content-ID of the entity at a node. Only valid when Has_Content_Id.
   function Content_Id (Tree : Mime_Tree; Node : Node_Reference) return String
     with Pre => Node in 1 .. Node_Count (Tree)
                 and then Has_Content_Id (Tree, Node);

   --  The number of children of a multipart entity (0 for other kinds).
   function Child_Count (Tree : Mime_Tree; Node : Node_Reference) return Natural
     with Pre => Node in 1 .. Node_Count (Tree);

   --  The node index of a multipart entity's child at a one-based position,
   --  in serialization order (invariant MIME-002).
   function Child
     (Tree : Mime_Tree; Node : Node_Reference; Index : Positive)
      return Node_Reference
     with Pre => Node in 1 .. Node_Count (Tree)
                 and then Index <= Child_Count (Tree, Node);

   --  For a multipart/alternative entity, the most-preferred (most rich)
   --  representation -- by contract the LAST child.
   --  @param Tree The tree.
   --  @param Node A multipart/alternative entity node.
   --  @return The node index of the most-preferred child.
   function Preferred_Alternative
     (Tree : Mime_Tree; Node : Node_Reference) return Node_Reference
     with Pre => Node in 1 .. Node_Count (Tree)
                 and then Multipart_Kind (Media (Tree, Node)) = Alternative
                 and then Child_Count (Tree, Node) >= 1;

   --  For a multipart/related entity, the root child. When a start Content-ID
   --  was given it is the child with that Content-ID; otherwise the first child.
   --  @param Tree The tree.
   --  @param Node A multipart/related entity node.
   --  @return The node index of the root child.
   function Related_Root
     (Tree : Mime_Tree; Node : Node_Reference) return Node_Reference
     with Pre => Node in 1 .. Node_Count (Tree)
                 and then Multipart_Kind (Media (Tree, Node)) = Related
                 and then Child_Count (Tree, Node) >= 1;

   --  The preamble text of a multipart entity (empty when none or other kind).
   function Preamble (Tree : Mime_Tree; Node : Node_Reference) return String
     with Pre => Node in 1 .. Node_Count (Tree);

   --  The epilogue text of a multipart entity (empty when none or other kind).
   function Epilogue (Tree : Mime_Tree; Node : Node_Reference) return String
     with Pre => Node in 1 .. Node_Count (Tree);

   ---------------------------------------------------------------------------
   --  Transport requirements (the load-bearing mapping)
   ---------------------------------------------------------------------------

   --  The transport class the whole tree requires: the maximum over every
   --  entity's content-transfer-encoding. Multipart entities contribute
   --  Seven_Bit (their own body is just boundaries and structure).
   function Transport_Requirement (Tree : Mime_Tree) return Transport_Class;

   --  The transport class the sub-tree rooted at Node requires.
   function Transport_Requirement
     (Tree : Mime_Tree; Node : Node_Reference) return Transport_Class
     with Pre => Node in 1 .. Node_Count (Tree);

   --  Whether the tree requires 8BITMIME (its transport class is Eight_Bit).
   function Requires_8bitmime (Tree : Mime_Tree) return Boolean is
     (Transport_Requirement (Tree) = Eight_Bit);

   --  Whether the tree requires BINARYMIME (its transport class is Binary).
   --  BINARYMIME is inseparable from CHUNKING and BDAT (invariant TXN-005), so
   --  Requires_Chunking and Requires_Bdat report the same condition.
   function Requires_Binarymime (Tree : Mime_Tree) return Boolean is
     (Transport_Requirement (Tree) = Binary);

   --  Whether the tree requires the CHUNKING extension. Equivalent to
   --  Requires_Binarymime (invariant TXN-005: BINARYMIME needs CHUNKING).
   function Requires_Chunking (Tree : Mime_Tree) return Boolean is
     (Requires_Binarymime (Tree));

   --  Whether the tree requires BDAT framing. Equivalent to Requires_Binarymime
   --  (invariant TXN-005: BINARYMIME needs BDAT).
   function Requires_Bdat (Tree : Mime_Tree) return Boolean is
     (Requires_Binarymime (Tree));

   --  Whether any part of the tree requires SMTPUTF8 -- true when any media-type
   --  or disposition parameter anywhere in the tree carries a non-ASCII value.
   function Requires_Smtputf8 (Tree : Mime_Tree) return Boolean;

private

   ---------------------------------------------------------------------------
   --  Compile-time storage ceilings
   ---------------------------------------------------------------------------
   --
   --  A Mime_Tree is a fixed-capacity node arena. Each configured limit is
   --  clamped to the matching ceiling here, so the value is bounded whatever the
   --  profile says. The ceilings are chosen so a realistic message fits and the
   --  by-value size stays on the order of a header set: the parameter arrays
   --  inside each node's media type dominate (Max_Nodes x Max_Params entries),
   --  so the parameter ceilings are kept modest.

   Max_Nodes               : constant := 32;   --  clamps Max_Parts
   Max_Children_Storage    : constant := 32;   --  clamps Max_Children
   Max_Depth_Storage       : constant := 16;   --  clamps Max_Depth
   Max_Attach_Storage      : constant := 32;   --  clamps Max_Attachments
   Max_Params_Storage      : constant := 6;    --  clamps Max_Parameters

   Max_Token_Storage       : constant := 96;
   Max_Param_Name_Storage  : constant := 96;
   Max_Param_Value_Storage : constant := 200;
   Max_Param_Lang_Storage  : constant := 48;
   Max_Param_Fb_Storage    : constant := 200;
   Max_Filename_Storage    : constant := 200;
   Max_Content_Id_Storage  : constant := 128;
   Max_Text_Storage        : constant := 256;  --  preamble / epilogue

   --  Planning thresholds for the RFC 2231 continuation policy. Deterministic;
   --  the exact byte split is a later phase.
   Continuation_Threshold  : constant := 76;
   Continuation_Seg_Size   : constant := 60;

   package Token_Store is new Smtplib.Text.Bounded (Max_Token_Storage);
   package PName_Store is new Smtplib.Text.Bounded (Max_Param_Name_Storage);
   package PValue_Store is new Smtplib.Text.Bounded (Max_Param_Value_Storage);
   package PLang_Store is new Smtplib.Text.Bounded (Max_Param_Lang_Storage);
   package PFb_Store is new Smtplib.Text.Bounded (Max_Param_Fb_Storage);
   package Filename_Store is new Smtplib.Text.Bounded (Max_Filename_Storage);
   package Cid_Store is new Smtplib.Text.Bounded (Max_Content_Id_Storage);
   package Text_Store is new Smtplib.Text.Bounded (Max_Text_Storage);

   ---------------------------------------------------------------------------
   --  Content parameter
   ---------------------------------------------------------------------------

   type Content_Parameter is record
      Name         : PName_Store.Bounded_String  := PName_Store.Empty;
      Value        : PValue_Store.Bounded_String := PValue_Store.Empty;
      Lang         : PLang_Store.Bounded_String  := PLang_Store.Empty;
      Fallback     : PFb_Store.Bounded_String    := PFb_Store.Empty;
      Has_Lang     : Boolean := False;
      Has_Fb       : Boolean := False;
      Non_Ascii    : Boolean := False;
      Ext_Encoding : Boolean := False;
      Continuation : Boolean := False;
      Segments     : Positive := 1;
   end record;

   type Parameter_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Content_Parameter;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  Media type
   ---------------------------------------------------------------------------

   type Param_Array is array (1 .. Max_Params_Storage) of Content_Parameter;

   type Media_Type is record
      Main   : Token_Store.Bounded_String := Token_Store.Empty;
      Sub    : Token_Store.Bounded_String := Token_Store.Empty;
      Count  : Natural     := 0;
      Params : Param_Array := [others => <>];
   end record;

   type Media_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Media_Type;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  Content disposition
   ---------------------------------------------------------------------------

   type Content_Disposition is record
      Present          : Boolean := False;
      Kind             : Disposition_Kind := Inline;
      Ext_Token        : Token_Store.Bounded_String := Token_Store.Empty;
      Has_Filename     : Boolean := False;
      Filename         : Filename_Store.Bounded_String := Filename_Store.Empty;
      Has_Size         : Boolean := False;
      Size             : Content_Size := 0;
      Has_Creation     : Boolean := False;
      Creation         : Smtplib.Headers.Header_Date;
      Has_Modification : Boolean := False;
      Modification     : Smtplib.Headers.Header_Date;
   end record;

   No_Disposition : constant Content_Disposition := (Present => False, others => <>);

   type Disposition_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Content_Disposition;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  The node arena
   ---------------------------------------------------------------------------

   subtype Node_Index is Natural range 0 .. Max_Nodes;
   subtype Real_Node is Node_Index range 1 .. Max_Nodes;

   type Child_Array is array (1 .. Max_Children_Storage) of Node_Index;

   --  A single entity node. Media and disposition are common to every kind; the
   --  variant carries the leaf's content reference and Content-ID, or the
   --  multipart's children and preamble/epilogue.
   type Node_Record (Kind : Entity_Kind := Discrete_Entity) is record
      Media : Media_Type;
      Disp  : Content_Disposition := No_Disposition;
      case Kind is
         when Discrete_Entity | Encapsulated_Entity =>
            Encoding : Content_Transfer_Encoding := CTE_7bit;
            Content  : Content_Reference := null;
            Has_Cid  : Boolean := False;
            Cid      : Cid_Store.Bounded_String := Cid_Store.Empty;
         when Multipart_Entity =>
            Kids         : Natural := 0;
            Children     : Child_Array := [others => 0];
            Has_Preamble : Boolean := False;
            Preamble     : Text_Store.Bounded_String := Text_Store.Empty;
            Has_Epilogue : Boolean := False;
            Epilogue     : Text_Store.Bounded_String := Text_Store.Empty;
            Has_Start    : Boolean := False;
            Start        : Cid_Store.Bounded_String := Cid_Store.Empty;
      end case;
   end record;

   type Node_Storage is array (Real_Node) of Node_Record;

   type Mime_Tree is record
      Count       : Node_Index := 0;
      Root        : Node_Index := 0;
      Tree_Depth  : Natural    := 0;
      Attachments : Natural    := 0;
      Nodes       : Node_Storage := [others => <>];
   end record;

   type Build_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Mime_Tree;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

end Smtplib.Mime;

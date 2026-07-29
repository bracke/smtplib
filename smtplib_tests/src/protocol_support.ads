--  Protocol_Support -- shared doubles for the Phase-6 protocol tests: octet
--  sinks (a capturing buffer, a fault-injecting failing sink, and a
--  connection-backed sink), a per-chunk BDAT acknowledger over the scripted
--  connection, and small octet/string helpers. Deterministic and tasking-free.
with Smtplib;
with Smtplib.Network.Connections;
with Smtplib.Protocol;
with Smtplib.Protocol.Bdat;
with Smtplib.Protocol_Replies;

with Scripted_Servers;

package Protocol_Support is

   use Smtplib;

   package Conns renames Smtplib.Network.Connections;
   package Prot renames Smtplib.Protocol;
   package Bdat renames Smtplib.Protocol.Bdat;
   package R renames Smtplib.Protocol_Replies;
   package SS renames Scripted_Servers;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  Octets from a String, one octet per character code.
   function Bytes (S : String) return Octet_Array;

   --  A String from octets, one character per octet.
   function To_String (Data : Octet_Array) return String;

   ---------------------------------------------------------------------------
   --  Capturing sink: accumulates every accepted octet.
   ---------------------------------------------------------------------------

   Max_Capture : constant := 65_536;

   type Capturing_Sink is new Prot.Octet_Sink with private;

   overriding procedure Put
     (Sink : in out Capturing_Sink;
      Data : Octet_Array;
      Ok   : out Boolean);

   --  The captured octets so far, as text.
   function Captured (Sink : Capturing_Sink) return String;

   --  How many octets were captured.
   function Captured_Length (Sink : Capturing_Sink) return Natural;

   --  Discard everything captured so far.
   procedure Reset (Sink : in out Capturing_Sink);

   ---------------------------------------------------------------------------
   --  Failing sink: accepts octets until the budget is crossed, then fails.
   ---------------------------------------------------------------------------

   --  A sink that accepts whole Puts while the running total stays within
   --  Budget; the first Put that would cross Budget is refused entirely (Ok
   --  False) and every later Put is refused too. Used to inject a sink failure
   --  at a precise cumulative output position.
   type Failing_Sink is new Prot.Octet_Sink with private;

   --  A failing sink that accepts at most Budget octets in total.
   function Make_Failing (Budget : Natural) return Failing_Sink;

   overriding procedure Put
     (Sink : in out Failing_Sink;
      Data : Octet_Array;
      Ok   : out Boolean);

   --  How many octets the failing sink accepted before refusing.
   function Accepted_By (Sink : Failing_Sink) return Natural;

   ---------------------------------------------------------------------------
   --  Connection sink: writes octets straight to a scripted connection.
   ---------------------------------------------------------------------------

   type Connection_Sink is new Prot.Octet_Sink with record
      Conn : access SS.Scripted_Connection;
   end record;

   overriding procedure Put
     (Sink : in out Connection_Sink;
      Data : Octet_Array;
      Ok   : out Boolean);

   ---------------------------------------------------------------------------
   --  BDAT acknowledger over the scripted connection + a reply parser.
   ---------------------------------------------------------------------------

   type Conn_Acknowledger is new Bdat.Chunk_Acknowledger with record
      Conn   : access SS.Scripted_Connection;
      Parser : access R.Reply_Parser;
   end record;

   overriding procedure Await_Chunk_Ack
     (Ack    : in out Conn_Acknowledger;
      Result : out Bdat.Ack_Result);

   ---------------------------------------------------------------------------
   --  Drive one reply out of a scripted connection into a parser.
   ---------------------------------------------------------------------------

   --  Read from Conn into Parser until it leaves Incomplete or the stream ends;
   --  on end-of-stream, notify the parser so a mid-reply closure is incomplete.
   procedure Drive_Reply
     (Conn   : in out SS.Scripted_Connection;
      Parser : in out R.Reply_Parser;
      Status : out R.Parse_Status);

private

   type Capturing_Sink is new Prot.Octet_Sink with record
      Len  : Natural := 0;
      Data : Octet_Array (1 .. Max_Capture) := [others => 0];
   end record;

   type Failing_Sink is new Prot.Octet_Sink with record
      Budget   : Natural := 0;
      Accepted : Natural := 0;
   end record;

end Protocol_Support;

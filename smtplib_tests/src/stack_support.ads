--  Stack_Support -- shared scaffolding for the hostile-server and fault-
--  injection suites: the session backend doubles, a ready-session opener over a
--  scripted server, capability helpers, and a text serialization plan. Factored
--  out so HOSTILE-* and FAULT-* drive the real session/transaction stack the
--  same way the functional suites do, without duplicating the wiring.
with Smtplib;
with Smtplib.Capabilities;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;
with Smtplib.Serialization;
with Smtplib.Sessions;

with Scripted_Servers;

package Stack_Support is

   use Smtplib;

   package Caps renames Smtplib.Capabilities;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Connectors renames Smtplib.Network.Connectors;
   package Net renames Smtplib.Network;
   package Res renames Smtplib.Network.Resolution;
   package Ser renames Smtplib.Serialization;
   package Sess renames Smtplib.Sessions;
   package SS renames Scripted_Servers;

   --  A resolver that returns one loopback address.
   type Fixed_Resolver is limited new Res.Resolver with null record;
   overriding procedure Resolve
     (This       : in out Fixed_Resolver;
      Host       : Net.Host_Name;
      Preference : Net.Family_Preference;
      Context    : Clk.Operation_Context;
      Addresses  : out Res.Resolved_Addresses;
      Status     : out Res.Resolve_Status);

   --  A connector that hands back a fixed connection reference.
   type Fixed_Connector is limited new Connectors.Connector with record
      Conn : Conns.Connection_Reference := null;
   end record;
   overriding procedure Connect
     (This          : in out Fixed_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status);

   --  A plaintext endpoint for the loopback double.
   function Endpoint return Net.Endpoint;

   --  Open a session against Script over the scripted connection C, wiring the
   --  loopback doubles. Returns the open outcome for the caller to inspect.
   procedure Open_Ready
     (C      : aliased in out SS.Scripted_Connection;
      Rslv   : aliased in out Fixed_Resolver'Class;
      Cnr    : aliased in out Fixed_Connector'Class;
      S      : in out Sess.Session;
      Script : SS.Script;
      Result : out Sess.Open_Result);

   --  An EHLO capability reply line set advertising the chosen extensions.
   function Ehlo_Reply
     (Pipelining : Boolean := False;
      Size       : Boolean := True;
      Eight_Bit  : Boolean := False;
      Chunking   : Boolean := False) return String;

   --  A capability snapshot parsed from an EHLO reply string.
   function Make_Caps
     (Ehlo : String; Gen : Caps.Generation_Number := 1) return Caps.Capability_Set;

   --  A serialization plan for a small text/plain message (content bytes are the
   --  caller's own; the plan only carries decisions and sizes).
   function Text_Plan return Ser.Serialization_Plan;

   --  A serialization plan for a small binary application/octet-stream message
   --  (drives BDAT/BINARYMIME preparation).
   function Binary_Plan return Ser.Serialization_Plan;

end Stack_Support;

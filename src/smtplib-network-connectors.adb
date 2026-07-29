--  Smtplib.Network.Connectors -- bodies for the policy derivation and the
--  sequential reference driver.

package body Smtplib.Network.Connectors is

   use type Smtplib.Limits.Limit_Value;

   function Policy_From
     (Limits : Smtplib.Limits.Resource_Limits) return Attempt_Policy is
     (Max_Parallel => Limits.Max_Parallel_Connection_Attempts,
      Max_Total    => Limits.Max_Total_Connection_Attempts,
      Stagger      => 0.25);

   --  Turn the total-attempt cap into a small loop budget, clamped so it never
   --  exceeds the number of addresses actually available.
   function Budget
     (Max_Total : Smtplib.Limits.Limit_Value; Available : Natural) return Natural
   is
   begin
      if Max_Total >= Smtplib.Limits.Limit_Value (Available) then
         return Available;
      else
         return Natural (Max_Total);
      end if;
   end Budget;

   procedure Sequential_Connect
     (Connect_With  : in out Connector'Class;
      Targets       : Resolution.Resolved_Addresses;
      Endpoint_Info : Endpoint;
      Policy        : Attempt_Policy;
      Context       : Clocks.Operation_Context;
      Conn          : out Connections.Connection_Reference;
      Attempts      : out Smtplib.Attempt_Count;
      Status        : out Connect_Status)
   is
      Available : constant Natural := Resolution.Count (Targets);
      Cap       : constant Natural := Budget (Policy.Max_Total, Available);
      Last      : Connect_Status := Connect_Failed;
   begin
      Conn := null;
      Attempts := 0;

      for Index in 1 .. Cap loop
         if Clocks.Cancel_Requested (Context) then
            Status := Connect_Cancelled;
            return;
         end if;
         if Clocks.Deadline_Reached (Context) then
            Status := Connect_Timed_Out;
            return;
         end if;

         Attempts := Attempts + 1;
         declare
            Attempt_Status : Connect_Status;
         begin
            Connect_With.Connect
              (Target        => Resolution.Element (Targets, Index),
               Endpoint_Info => Endpoint_Info,
               Context       => Context,
               Conn          => Conn,
               Status        => Attempt_Status);
            case Attempt_Status is
               when Connected =>
                  Status := Connected;
                  return;
               when Connect_Cancelled | Connect_Timed_Out =>
                  Status := Attempt_Status;
                  return;
               when Connect_Refused | Connect_Failed =>
                  Last := Attempt_Status;
                  Conn := null;
            end case;
         end;
      end loop;

      Status := Last;
   end Sequential_Connect;

end Smtplib.Network.Connectors;

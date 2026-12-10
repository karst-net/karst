// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package azuredriver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v7"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v7"
)

// sdkAPI is cloudAPI over the Azure SDK's clients, all scoped to one
// resource group.
type sdkAPI struct {
	resourceGroup string
	vms           *armcompute.VirtualMachinesClient
	ips           *armnetwork.PublicIPAddressesClient
	nics          *armnetwork.InterfacesClient
}

// mapErr turns Azure's 404 into errNotFound.
func mapErr(err error) error {
	var re *azcore.ResponseError
	if errors.As(err, &re) && re.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", errNotFound, re.ErrorCode)
	}
	return err
}

func (a *sdkAPI) GetVM(ctx context.Context, name string) (*armcompute.VirtualMachine, error) {
	resp, err := a.vms.Get(ctx, a.resourceGroup, name, nil)
	if err != nil {
		return nil, mapErr(err)
	}
	return &resp.VirtualMachine, nil
}

// StartCreateVM returns once Azure accepts the request; the poller is
// dropped, and the creation carries on without it.
func (a *sdkAPI) StartCreateVM(ctx context.Context, name string, vm armcompute.VirtualMachine) error {
	_, err := a.vms.BeginCreateOrUpdate(ctx, a.resourceGroup, name, vm, nil)
	return mapErr(err)
}

// PowerOffVM shuts the guest down gracefully and waits for it.
func (a *sdkAPI) PowerOffVM(ctx context.Context, name string) error {
	poller, err := a.vms.BeginPowerOff(ctx, a.resourceGroup, name, &armcompute.VirtualMachinesClientBeginPowerOffOptions{SkipShutdown: to.Ptr(false)})
	if err != nil {
		return mapErr(err)
	}
	_, err = poller.PollUntilDone(ctx, nil)
	return mapErr(err)
}

func (a *sdkAPI) StartDeleteVM(ctx context.Context, name string) error {
	_, err := a.vms.BeginDelete(ctx, a.resourceGroup, name, nil)
	return mapErr(err)
}

// RunShellScript runs script on the VM, waits for it, and returns what it
// wrote: Run Command reports a script's exit status only through its output.
func (a *sdkAPI) RunShellScript(ctx context.Context, name string, script []string) (string, error) {
	lines := make([]*string, len(script))
	for i := range script {
		lines[i] = &script[i]
	}
	poller, err := a.vms.BeginRunCommand(ctx, a.resourceGroup, name, armcompute.RunCommandInput{
		CommandID: to.Ptr("RunShellScript"),
		Script:    lines,
	}, nil)
	if err != nil {
		return "", mapErr(err)
	}
	resp, err := poller.PollUntilDone(ctx, nil)
	if err != nil {
		return "", mapErr(err)
	}
	var out strings.Builder
	for _, status := range resp.Value {
		if status != nil && status.Message != nil {
			out.WriteString(*status.Message)
			out.WriteString("\n")
		}
	}
	return out.String(), nil
}

func (a *sdkAPI) GetPublicIP(ctx context.Context, name string) (*armnetwork.PublicIPAddress, error) {
	resp, err := a.ips.Get(ctx, a.resourceGroup, name, nil)
	if err != nil {
		return nil, mapErr(err)
	}
	return &resp.PublicIPAddress, nil
}

func (a *sdkAPI) CreatePublicIP(ctx context.Context, name string, ip armnetwork.PublicIPAddress) (*armnetwork.PublicIPAddress, error) {
	poller, err := a.ips.BeginCreateOrUpdate(ctx, a.resourceGroup, name, ip, nil)
	if err != nil {
		return nil, mapErr(err)
	}
	resp, err := poller.PollUntilDone(ctx, nil)
	if err != nil {
		return nil, mapErr(err)
	}
	return &resp.PublicIPAddress, nil
}

func (a *sdkAPI) StartDeletePublicIP(ctx context.Context, name string) error {
	_, err := a.ips.BeginDelete(ctx, a.resourceGroup, name, nil)
	return mapErr(err)
}

func (a *sdkAPI) GetNIC(ctx context.Context, name string) (*armnetwork.Interface, error) {
	resp, err := a.nics.Get(ctx, a.resourceGroup, name, nil)
	if err != nil {
		return nil, mapErr(err)
	}
	return &resp.Interface, nil
}

func (a *sdkAPI) CreateNIC(ctx context.Context, name string, nic armnetwork.Interface) (*armnetwork.Interface, error) {
	poller, err := a.nics.BeginCreateOrUpdate(ctx, a.resourceGroup, name, nic, nil)
	if err != nil {
		return nil, mapErr(err)
	}
	resp, err := poller.PollUntilDone(ctx, nil)
	if err != nil {
		return nil, mapErr(err)
	}
	return &resp.Interface, nil
}

func (a *sdkAPI) StartDeleteNIC(ctx context.Context, name string) error {
	_, err := a.nics.BeginDelete(ctx, a.resourceGroup, name, nil)
	return mapErr(err)
}

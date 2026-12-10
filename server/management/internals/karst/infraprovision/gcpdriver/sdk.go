// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package gcpdriver

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2/apierror"
	"google.golang.org/api/googleapi"
)

// New builds a Driver from a ready instances client for defaults.Project;
// infraconnections builds it from the connection's decrypted secret.
func New(instances *compute.InstancesClient, defaults LaunchDefaults) *Driver {
	return &Driver{api: &sdkAPI{project: defaults.Project, instances: instances}, defaults: defaults}
}

// sdkAPI is cloudAPI over the Compute Engine instances client.
type sdkAPI struct {
	project   string
	instances *compute.InstancesClient
}

// mapErr turns GCE's 404 into errNotFound, 409 into errAlreadyExists and
// "resource not ready" (an instance mid-operation) into errNotReady.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	code, reasons := 0, []string(nil)
	var ge *googleapi.Error
	var ae *apierror.APIError
	switch {
	case errors.As(err, &ge):
		code = ge.Code
		for _, item := range ge.Errors {
			reasons = append(reasons, item.Reason)
		}
	case errors.As(err, &ae):
		code, reasons = ae.HTTPCode(), []string{ae.Reason()}
	}
	switch code {
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", errNotFound, err)
	case http.StatusConflict:
		return fmt.Errorf("%w: %s", errAlreadyExists, err)
	}
	for _, r := range reasons {
		if r == "resourceNotReady" {
			return fmt.Errorf("%w: %s", errNotReady, err)
		}
	}
	return err
}

// sdkOperation adapts *compute.Operation, whose Wait takes call options,
// and maps its failure.
type sdkOperation struct{ op *compute.Operation }

func (o sdkOperation) Wait(ctx context.Context) error { return mapErr(o.op.Wait(ctx)) }

func started(op *compute.Operation, err error) (operation, error) {
	if err != nil {
		return nil, mapErr(err)
	}
	return sdkOperation{op}, nil
}

func (a *sdkAPI) Get(ctx context.Context, zone, name string) (*computepb.Instance, error) {
	instance, err := a.instances.Get(ctx, &computepb.GetInstanceRequest{Project: a.project, Zone: zone, Instance: name})
	return instance, mapErr(err)
}

func (a *sdkAPI) Insert(ctx context.Context, zone string, instance *computepb.Instance) (operation, error) {
	return started(a.instances.Insert(ctx, &computepb.InsertInstanceRequest{Project: a.project, Zone: zone, InstanceResource: instance}))
}

func (a *sdkAPI) Stop(ctx context.Context, zone, name string) (operation, error) {
	return started(a.instances.Stop(ctx, &computepb.StopInstanceRequest{Project: a.project, Zone: zone, Instance: name}))
}

func (a *sdkAPI) Delete(ctx context.Context, zone, name string) (operation, error) {
	return started(a.instances.Delete(ctx, &computepb.DeleteInstanceRequest{Project: a.project, Zone: zone, Instance: name}))
}

func (a *sdkAPI) SetMetadata(ctx context.Context, zone, name string, metadata *computepb.Metadata) (operation, error) {
	return started(a.instances.SetMetadata(ctx, &computepb.SetMetadataInstanceRequest{Project: a.project, Zone: zone, Instance: name, MetadataResource: metadata}))
}

func (a *sdkAPI) Reset(ctx context.Context, zone, name string) (operation, error) {
	return started(a.instances.Reset(ctx, &computepb.ResetInstanceRequest{Project: a.project, Zone: zone, Instance: name}))
}
